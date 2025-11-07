import { Duration } from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as eb from 'aws-cdk-lib/aws-elasticbeanstalk';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subscriptions from 'aws-cdk-lib/aws-sns-subscriptions';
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

        const memoryMetric = new cloudwatch.Metric({
            namespace: props.ebEnv.environmentName!,
            metricName: 'mem_used_percent',
            statistic: 'Maximum',
            period: Duration.minutes(1)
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
