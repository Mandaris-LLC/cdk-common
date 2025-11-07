import { Duration } from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as eb from 'aws-cdk-lib/aws-elasticbeanstalk';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subscriptions from 'aws-cdk-lib/aws-sns-subscriptions';
import { AwsCustomResource, AwsCustomResourcePolicy, PhysicalResourceId } from 'aws-cdk-lib/custom-resources';
import { Construct } from 'constructs';

interface EbCpuAlarmStackProps {
    ebEnv: eb.CfnEnvironment;
    notificationEmail?: string;
    cpuThresholdPercent?: number;
}

export class EbCpuAlarmStack extends Construct {
    constructor(scope: Construct, id: string, props: EbCpuAlarmStackProps) {
        super(scope, id);

        const threshold = props.cpuThresholdPercent ?? 30;

        const lookupRole = new iam.Role(this, `${id}-${props.ebEnv.environmentName}-AwsCustomResourceRole`, {
            assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com')
        });
        lookupRole.addToPolicy(
            new iam.PolicyStatement({
                resources: ['*'],
                actions: ['tag:GetResources', 'autoscaling:DescribeAutoScalingGroups', 'logs:CreateLogGroup', 'logs:CreateLogStream', 'logs:PutLogEvents']
            })
        );

        const asgLookup = new AwsCustomResource(this, `${id}-${props.ebEnv.environmentName}-AwsCustomResource`, {
            policy: AwsCustomResourcePolicy.fromSdkCalls({
                resources: AwsCustomResourcePolicy.ANY_RESOURCE
            }),
            onUpdate: {
                service: 'AutoScaling',
                action: 'describeAutoScalingGroups',
                parameters: {
                    Filters: [
                        {
                            Name: 'tag:elasticbeanstalk:environment-name',
                            Values: [props.ebEnv.environmentName]
                        }
                    ]
                },
                outputPaths: ['AutoScalingGroups.0.AutoScalingGroupName', 'AutoScalingGroups.0.AutoScalingGroupARN'],
                // tie it to env so re-deploy updates
                physicalResourceId: PhysicalResourceId.of(`${props.ebEnv.logicalId}-ASG-Id`)
            },
            installLatestAwsSdk: false,
            functionName: `${id}-AsgLookupFn`,
            timeout: Duration.minutes(1),
            role: lookupRole
        });

        asgLookup.node.addDependency(props.ebEnv);

        const asgName = asgLookup.getResponseField('AutoScalingGroups.0.AutoScalingGroupName');

        const cpuMetric = new cloudwatch.Metric({
            namespace: 'AWS/EC2',
            metricName: 'CPUUtilization',
            dimensionsMap: {
                AutoScalingGroupName: asgName
            },
            statistic: 'Maximum',
            period: Duration.minutes(1)
        });

        const alarm = new cloudwatch.Alarm(this, 'EbCpuHigh', {
            alarmName: `/aws/elasticbeanstalk/${props.ebEnv.environmentName}/HighCPUUtilization`,
            metric: cpuMetric,
            threshold,
            evaluationPeriods: 1,
            datapointsToAlarm: 1,
            comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
            alarmDescription: `CPU utilization >= ${threshold}% for EB environment ${props.ebEnv.environmentName}`
        });

        if (props.notificationEmail) {
            const topic = new sns.Topic(this, 'EbCpuHighAlertsTopic', {
                displayName: `CPU High Alerts for ${props.ebEnv.environmentName?.replace(/-/g, ' ')}`
            });
            topic.addSubscription(new subscriptions.EmailSubscription(props.notificationEmail));
            alarm.addAlarmAction(new cwActions.SnsAction(topic));
        }
    }
}
