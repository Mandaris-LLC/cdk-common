import * as cdk from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as destinations from 'aws-cdk-lib/aws-lambda-destinations';
import * as node from 'aws-cdk-lib/aws-lambda-nodejs';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as secrets from 'aws-cdk-lib/aws-secretsmanager';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subscriptions from 'aws-cdk-lib/aws-sns-subscriptions';
import * as ssm from 'aws-cdk-lib/aws-ssm';
import { Construct } from 'constructs';

export interface LogErrorAlarmStackProps {
    logGroupName: string;
    namespace: string;
    displayName: string;
    notificationEmail: string;
    alarmThreshold?: number;
    alarmEvaluationPeriods?: number;
    ignorePatterns?: string[];
    domain: string;
    lookbackMinutes?: number;
}

export class LogErrorAlarmStack extends Construct {
    public readonly loadBalancerArn: string;

    public readonly loadBalancerDns: string;

    constructor(scope: Construct, id: string, props: LogErrorAlarmStackProps) {
        super(scope, id);

        const logGroup = logs.LogGroup.fromLogGroupName(this, `${id}-LogGroup`, props.logGroupName);

        new logs.MetricFilter(this, `${id}-LogGroupMetricFilter`, {
            logGroup,
            metricNamespace: props.namespace,
            metricName: 'ErrorLogs',
            filterPattern: logs.FilterPattern.literal(
                `?"ERROR" ?"Error" ?"error" ${(props.ignorePatterns || []).map((pattern) => `-"${pattern}"`).join(' ')}`.trim()
            ),
            metricValue: '1'
        });

        const metric = new cloudwatch.Metric({
            period: cdk.Duration.minutes(1),
            namespace: props.namespace,
            statistic: 'Sum',
            metricName: 'ErrorLogs'
        });

        const alarm = new cloudwatch.Alarm(this, `${id}-ErrorAlaram`, {
            comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            threshold: props.alarmThreshold || 1,
            evaluationPeriods: props.alarmEvaluationPeriods || 1,
            datapointsToAlarm: 1,
            actionsEnabled: true,
            alarmName: `${props.namespace}/LogErrorAlarm`,
            alarmDescription: 'Alarm when error in logs detected',
            treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
            metric: metric
        });

        const fallbackTopic = new sns.Topic(scope, `${id}-ErrorAlarmTopic`, {
            displayName: `${props.displayName}-ErrorAlarmTopic`
        });

        fallbackTopic.addSubscription(new subscriptions.EmailSubscription(props.notificationEmail));

        const urlParameterName = `/alerts/${props.displayName}/${id}/function-url`;

        const fn = new node.NodejsFunction(this, `${id}-AlarmFormatterLambda`, {
            runtime: lambda.Runtime.NODEJS_20_X,
            functionName: `${props.displayName}-LogErrorAlarmHandler`,
            memorySize: 1024,
            timeout: cdk.Duration.seconds(60),
            entry: `${__dirname}/../lambda/alarm-email/index.ts`,
            handler: 'handler',
            environment: {
                LOG_GROUP_NAME: props.logGroupName,
                DISPLAY_NAME: props.displayName.replace(/-/g, ' '),
                NOTIFY_EMAIL: props.notificationEmail,
                EMAIL_FRPOM: `${props.displayName.replace(/-/g, ' ')} <no-reply@${props.domain}>`,
                IGNORE_PATTERNS: JSON.stringify(props.ignorePatterns ?? []),
                LOOKBACK_MINUTES: String(props.lookbackMinutes ?? 5),
                FUNCTION_URL_PARAM: urlParameterName
            },
            onFailure: new destinations.SnsDestination(fallbackTopic)
        });

        fn.addToRolePolicy(
            new iam.PolicyStatement({
                actions: ['logs:StartQuery', 'logs:GetQueryResults', 'logs:StopQuery', 'logs:DescribeLogGroups', 'logs:FilterLogEvents'],
                resources: ['*']
            })
        );
        fn.addToRolePolicy(
            new iam.PolicyStatement({
                actions: ['ses:SendEmail', 'ses:SendRawEmail'],
                resources: ['*']
            })
        );

        fn.addToRolePolicy(
            new iam.PolicyStatement({
                actions: ['cloudwatch:SetAlarmState'],
                resources: [alarm.alarmArn]
            })
        );

        const linkSecret = new secrets.Secret(this, `${id}-AlarmLinkSecret`, {
            description: 'HMAC secret for alarm function URL links'
        });

        fn.addEnvironment('LINK_SIGNING_SECRET_ARN', linkSecret.secretArn);
        linkSecret.grantRead(fn);

        const fnUrl = fn.addFunctionUrl({
            authType: lambda.FunctionUrlAuthType.NONE,
            cors: { allowedOrigins: ['*'], allowedMethods: [lambda.HttpMethod.GET] }
        });

        new ssm.StringParameter(this, `${id}-AlarmFormatterFnUrlParam`, {
            parameterName: urlParameterName,
            // name always starts with '/', but may contain tokens (e.g. a Lambda functionName), so CDK can't infer this
            simpleName: false,
            stringValue: fnUrl.url
        });

        const paramArn = cdk.Stack.of(this).formatArn({
            service: 'ssm',
            resource: 'parameter',
            resourceName: urlParameterName.replace(/^\//, '') // ARN for SSM param omits leading slash
        });

        fn.addToRolePolicy(
            new iam.PolicyStatement({
                actions: ['ssm:GetParameter'],
                resources: [paramArn]
            })
        );

        new events.Rule(this, `${id}-AlarmToLambdaRule`, {
            description: 'Invoke mailer Lambda on specific CloudWatch Alarm ALARM transitions',
            eventPattern: {
                source: ['aws.cloudwatch'],
                detailType: ['CloudWatch Alarm State Change'],
                detail: {
                    alarmName: [alarm.alarmName],
                    state: { value: ['ALARM'] }
                }
            },
            targets: [new targets.LambdaFunction(fn)]
        });
    }
}
