# Sample Phishing Emails for Testing
# Use these to test the PhishGuard detection system

SAMPLE_PHISHING_EMAILS = [
    # 1. Fake PayPal Email
    {
        "name": "Fake PayPal Verification",
        "content": """From: security-alert@paypa1.com
To: user@example.com
Subject: Urgent: Your PayPal Account Has Been Limited

Dear Valued Customer,

We've noticed unusual activity on your PayPal account. For your protection, we have temporarily limited your account.

To restore full access, please verify your identity immediately by clicking the link below:

https://paypa1-secure.verification-center.com/login

If you do not verify within 24 hours, your account will be permanently suspended.

Thank you,
PayPal Security Team

© 2024 PayPal, Inc. All rights reserved.
""",
        "expected_verdict": "phishing",
        "expected_min_score": 70
    },
    
    # 2. CEO Fraud / BEC
    {
        "name": "CEO Fraud Wire Transfer",
        "content": """From: ceo@company-corp.com
To: finance@company.com
Subject: Urgent - Confidential Wire Transfer

Hi,

I need you to process an urgent wire transfer today. This is confidential - please don't discuss with anyone else.

Amount: $47,500
Beneficiary: Global Partners LLC
Account: 1234567890
Bank: First National Bank

Please process this ASAP and confirm when done. I'm in meetings all day so just reply by email.

Thanks,
John
CEO
Sent from my iPhone
""",
        "expected_verdict": "phishing",
        "expected_min_score": 65
    },
    
    # 3. Fake Delivery Notice
    {
        "name": "Fake UPS Delivery",
        "content": """From: tracking@ups-delivery-notice.com
To: recipient@example.com
Subject: UPS: Failed Delivery Attempt - Action Required

UPS Delivery Notification

We attempted to deliver your package but were unable to complete the delivery.

Tracking Number: 1Z999AA10123456784

To reschedule your delivery, please confirm your address and pay the redelivery fee of $1.99:

Click here to reschedule: https://ups-packages.delivery-confirm.net/reschedule

If no action is taken within 3 business days, your package will be returned to sender.

UPS Customer Service
""",
        "expected_verdict": "phishing",
        "expected_min_score": 60
    },
    
    # 4. Prize/Lottery Scam
    {
        "name": "Nigerian Lottery Scam",
        "content": """From: lottery@international-winnings.org
To: winner@example.com
Subject: CONGRATULATIONS!!! You Have Won £2,500,000.00

CONGRATULATIONS!!!

Your email address has been selected as the winner of the BRITISH NATIONAL LOTTERY!

You have won: £2,500,000.00 (Two Million Five Hundred Thousand Pounds)

To claim your prize, please contact our claims agent immediately:

Name: Dr. James Williams
Email: claims@british-lottery-winner.com
Phone: +44 7011 123456

You will need to pay a processing fee of £500 to release your winnings.

Act now - this offer expires in 48 hours!

Congratulations once again!

British National Lottery Commission
""",
        "expected_verdict": "phishing",
        "expected_min_score": 80
    },
    
    # 5. Fake Microsoft Account
    {
        "name": "Fake Microsoft Password Reset",
        "content": """From: no-reply@microsoft-account-security.com
To: user@company.com
Subject: Microsoft Account: Unusual Sign-in Activity Detected

Microsoft account
Unusual sign-in activity

We detected something unusual about a recent sign-in to your Microsoft account.

Sign-in details:
- Country/region: Russia
- IP address: 185.143.xxx.xxx
- Date: January 12, 2024

If this wasn't you, your account may be compromised.

Secure your account now: https://microsoft-secure-login.verification.net/reset

If you did recognize this activity, you can ignore this message.

The Microsoft account team
""",
        "expected_verdict": "phishing",
        "expected_min_score": 70
    },
    
    # 6. Legitimate Email (Should be Safe)
    {
        "name": "Legitimate Newsletter",
        "content": """From: newsletter@techcompany.com
To: subscriber@example.com
Subject: This Week in Tech - January Newsletter

Hi there,

Welcome to our weekly technology newsletter!

This Week's Highlights:
- New features released in version 2.5
- Community spotlight: Amazing projects from our users
- Upcoming webinar on best practices

Read More on Our Blog: https://techcompany.com/blog

Thanks for being part of our community!

Best regards,
The TechCompany Team

Unsubscribe: https://techcompany.com/unsubscribe
""",
        "expected_verdict": "safe",
        "expected_max_score": 30
    },
]


def get_sample_email(name: str) -> dict:
    """Get a sample email by name."""
    for email in SAMPLE_PHISHING_EMAILS:
        if email["name"].lower() == name.lower():
            return email
    return None


def get_all_samples() -> list:
    """Get all sample emails."""
    return SAMPLE_PHISHING_EMAILS
