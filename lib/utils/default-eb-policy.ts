import * as iam from 'aws-cdk-lib/aws-iam';

export const DefaultEbRolePolicy = new iam.PolicyStatement({
    effect: iam.Effect.ALLOW,
    actions: ['ec2:DescribeTags'],
    resources: ['*']
});
