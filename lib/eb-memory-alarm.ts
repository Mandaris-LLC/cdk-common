import { Duration } from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as eb from 'aws-cdk-lib/aws-elasticbeanstalk';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subscriptions from 'aws-cdk-lib/aws-sns-subscriptions';
import { AwsCustomResource, AwsCustomResourcePolicy, PhysicalResourceId } from 'aws-cdk-lib/custom-resources';
import { Construct } from 'constructs';

interface EbMemoryAlarmStackProps {
    ebEnv: eb.CfnEnvironment;
    notificationEmail?: string;
    memoryThresholdPercent?: number;
}

export class EbMemoryAlarmStack extends Construct {
    constructor(scope: Construct, id: string, props: EbMemoryAlarmStackProps) {
        super(scope, id);

        const threshold = props.memoryThresholdPercent ?? 60;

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

        const memoryMetric = new cloudwatch.Metric({
            namespace: `/aws/elasticbeanstalk/${props.ebEnv.environmentName}`,
            metricName: 'mem_used_percent',
            statistic: 'Maximum',
            period: Duration.minutes(1),
            dimensionsMap: {
                AutoScalingGroupName: asgName
            }
        });

        const alarm = new cloudwatch.Alarm(this, 'EbMemoryHigh', {
            alarmName: `/aws/elasticbeanstalk/${props.ebEnv.environmentName}/HighMemoryUtilization`,
            metric: memoryMetric,
            threshold,
            evaluationPeriods: 1,
            datapointsToAlarm: 1,
            comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
            alarmDescription: `Memory utilization >= ${threshold}% for EB environment ${props.ebEnv.environmentName}`
        });

        if (props.notificationEmail) {
            const topic = new sns.Topic(this, 'EbMemoryHighAlertsTopic', {
                displayName: `Memory High Alerts for ${props.ebEnv.environmentName?.replace(/-/g, ' ')}`
            });
            topic.addSubscription(new subscriptions.EmailSubscription(props.notificationEmail));
            alarm.addAlarmAction(new cwActions.SnsAction(topic));
        }
    }
}
