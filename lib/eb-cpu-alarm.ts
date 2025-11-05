import { Duration } from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subscriptions from 'aws-cdk-lib/aws-sns-subscriptions';
import { Construct } from 'constructs';

interface EbCpuAlarmStackProps {
    environmentName: string;
    notifcationEmail?: string;
    cpuThresholdPercent?: number;
}

export class EbCpuAlarmStack extends Construct {
    constructor(scope: Construct, id: string, props: EbCpuAlarmStackProps) {
        super(scope, id);

        const threshold = props.cpuThresholdPercent ?? 30;

        const cpuMetric = new cloudwatch.Metric({
            namespace: 'AWS/ElasticBeanstalk',
            metricName: 'CPUUtilization',
            dimensionsMap: {
                EnvironmentName: props.environmentName
            },
            statistic: 'Maximum',
            period: Duration.minutes(1)
        });

        const alarm = new cloudwatch.Alarm(this, 'EbCpuHigh', {
            metric: cpuMetric,
            threshold,
            evaluationPeriods: 1,
            datapointsToAlarm: 1,
            comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
            alarmDescription: `CPU utilization >= ${threshold}% for EB environment ${props.environmentName}`
        });

        if (props.notifcationEmail) {
            const topic = new sns.Topic(this, 'EbCpuHighAlertsTopic', {
                displayName: `CPU High Alerts for ${props.environmentName.replace(/-/g, ' ')}`
            });
            topic.addSubscription(new subscriptions.EmailSubscription(props.notifcationEmail));
            alarm.addAlarmAction(new cwActions.SnsAction(topic));
        }
    }
}
