# Test user accounts

Create in the external tenant (Users -> New user -> Create customer), then complete any one-time setup.

| Config key | First factor | Second factor | Setup |
|---|---|---|---|
| `password_only` | password | none | email+password account; NOT in the CA MFA group |
| `password_mfa_email` | password | email OTP | in the CA MFA group; a registered email method |
| `password_mfa_sms` | password | SMS OTP | in the CA MFA group; a registered phone number |
| `email_otp` | email OTP | none | account created for the email-OTP user flow; mailbox you can read |

Rules
- Dedicated, throwaway users. Do not point this at real customers.
- Put passwords in `.env` (`EEID_PWD_*`), never in `config.json`, chat, or tickets.
- Smart lockout applies: the wrong-password tests make a single attempt each; do not loop them.
- Pre-register the MFA methods (sign in once through a web flow) so the native run reaches the OTP step instead of
  `enroll_required`.
- Every OTP-dependent scenario needs a mailbox/phone you can read in real time, hence `--interactive`.

password_only@team688996.testinator.email
password_mfa_email@team688996.testinator.email
password_mfa_sms@team688996.testinator.email
email_otp@team688996.testinator.email

Ruzu212740