import * as iam from 'aws-cdk-lib/aws-iam';

export const SendEmailIAMPolicy = new iam.PolicyStatement({
    sid: 'emailsending',
    resources: ['*'],
    actions: [
        'ses:SendEmail',
        'ses:SendTemplatedEmail',
        'ses:SendCustomVerificationEmail',
        'ses:SendRawEmail',
        'ses:SendBulkTemplatedEmail',
        'ses:VerifyEmailAddress'
    ]
});
