// Package privacy contains the project-owned text used by the built-in
// privacy policy. Deployments may extend the page but do not configure these
// sections.
package privacy

const DataCollection = `**We collect only what is necessary to provide our service:**

**Account Information:**
- Email address (for account recovery and notifications)
- Username (for identification)
- Password (stored securely hashed, never in plain text)

**Usage Information (with consent):**
- Pages visited and features used
- Browser type and device information
- Approximate location (country/region from IP, not precise)

**Technical Information:**
- IP address (for security and abuse prevention)
- Session data (for keeping you logged in)

**We do NOT collect:**
- Payment information (unless explicitly required by the service)
- Precise location data
- Data from other websites or apps`

const DataUsage = `**Your data is used solely to:**

- **Provide the service:** Account management, authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect your account
- **Communicate:** Service updates, security alerts, and (with consent) product news

**Your data is NEVER:**
- Sold to third parties
- Used for targeted advertising
- Shared without your explicit consent (except as required by law)`

const DataUsageIfSold = `**Your data may be used to:**

- **Provide the service:** Account management, authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect your account
- **Communicate:** Service updates, security alerts, and (with consent) product news
- **Third-party sharing:** Your data may be shared with or sold to third parties for analytics, advertising, or other purposes as described below

**Your rights:**
- You can opt out of data sales via your account privacy settings
- You can request deletion of your data at any time
- See "Your Rights" section below for details`

const DataSecurity = `**How we protect your data:**

- All data is stored on our servers (not third-party cloud services unless specified)
- Passwords are hashed using Argon2id (industry-standard, memory-hard algorithm)
- Regular security audits and updates
- Access controls and audit logging for admin actions`
