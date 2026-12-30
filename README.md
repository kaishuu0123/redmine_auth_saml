# Redmine Auth SAML

Log in to Redmine / RedMica with an external identity provider using SAML 2.0 (this plugin is the
Service Provider). Password login keeps working, so a wrong provider setting never locks the
administrator out.

SAML responses are verified with [ruby-saml](https://github.com/SAML-Toolkits/ruby-saml) 1.18.1 or
later (earlier versions have vulnerabilities such as signature verification bypass).

日本語: [README_ja.md](README_ja.md)

## Requirements

- Redmine 6.1 or 7.0, or RedMica 4.2
- Ruby 3.2 or later (RedMica 4.2 needs 3.3 or later)
- MySQL, MariaDB, PostgreSQL or SQLite

## Installation

```sh
cd /path/to/redmine
git clone https://github.com/kaishuu0123/redmine_auth_saml.git plugins/redmine_auth_saml   # keep this directory name
bundle install
bundle exec rails redmine:plugins:migrate RAILS_ENV=production
# restart Redmine
```

To uninstall:

```sh
bundle exec rails redmine:plugins:migrate NAME=redmine_auth_saml VERSION=0 RAILS_ENV=production
```

## Before you start

- Set **Host name** and **Protocol** in "Administration > Settings > General" to the real URL.
  The ACS URL and others are built from these settings, not from the request's Host header.
- Use **HTTPS** in production.
- Keep the server clock synchronized with NTP.

## Settings

### Defaults

"Automatic user creation" is **on**. **Everybody who can authenticate at the IdP can get a
Redmine account** (an active one, even if self-registration is disabled). To limit who can, restrict the
assignment at the IdP or turn this setting off.

To connect existing users to the IdP, turn on linking by the user or by email address (both off by
default). With both off, a login fails if the email address or login at the provider belongs to an existing user; otherwise another, new account is created.

### All settings

Under "Administration > Plugins > Redmine Auth SAML > Configure".

| SP value | For the host name `redmine.example.com` |
|---|---|
| ACS URL | `https://redmine.example.com/saml/acs` |
| SP entity ID | `https://redmine.example.com/saml/metadata` (can be changed) |
| Metadata URL | `https://redmine.example.com/saml/metadata` |

| Setting | Description |
|---|---|
| IdP entity ID / SSO URL / signing certificate | As shown by the IdP. The SSO URL is the HTTP-Redirect binding |
| Identifier attribute | What identifies the account; NameID if blank. Use a value that **never changes and is never reassigned** |
| Login attribute | Login of automatically created users; the email address if blank |
| Email / first name / last name attribute | `email` / `firstName` / `lastName` by default |
| Linking by users | Off by default. While off, administrator accounts cannot be linked |
| Link by email address | Off by default |
| Automatic user creation | On by default |
| SHA-1 signatures | Off by default |

## Re-authentication for sensitive actions (sudo mode)

Redmine asks for the password again before actions such as showing the API key or managing users
(`sudo_mode`, on by default). Users whose account was created through SAML do not know their password,
so users who logged in with SAML are handled in one of two ways.

Unlike a password login, logging in through SAML does not count as a confirmation, because a user with a session at
the IdP gets in without entering anything. Sensitive actions ask for "authenticate again" once.

- **Authenticate again at the IdP (default)**: a button above the password field sends the user to the IdP
  with `ForceAuthn`, and the `AuthnInstant` of the signed assertion is checked. An IdP that ignores the
  request makes the re-authentication fail.
  **Keycloak puts the time of the response in `AuthnInstant`, so this check alone cannot tell that
  re-authentication was skipped** (removing `ForceAuthn` from the request in the browser gets through without
  a password). Configure "Signed AuthnRequests" below and make the IdP require the signature.
  Input is not carried over, so the action has to be repeated. Users who have a password can still use it.
- **"Password confirmation" (off by default)**: for IdPs that do not support re-authentication with
  `ForceAuthn`. Users who logged in with SAML are not asked, which also removes the protection against
  somebody else using a session left open. Users who logged in with a password are still asked.

### Signed AuthnRequests

Optional. When an SP certificate and private key are set, AuthnRequests are signed (RSA-SHA256). If the IdP
requires the signature, users cannot alter the request. Set this up if you use re-authentication with
Keycloak. A key pair can be created like this:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=redmine-auth-saml" -keyout sp.key -out sp.crt
```

Paste the contents of `sp.crt` and `sp.key` into "SP signing certificate" and "SP signing private key".
The private key is stored unencrypted in the database.

## Logout (single logout)

Normally, logging out of Redmine leaves you logged in at the IdP, so pressing the button again logs you in without a
password. With "Logout at the IdP" (off by default), users who logged in with SAML are also logged out at the IdP when
they log out. This affects other services using the same IdP.

- Set "IdP logout URL". When it is empty, only Redmine is logged out.
- Register the logout URL of this Redmine (`https://<host name and path>/saml/slo`) at the IdP.
- With a signing key configured, logout requests are signed too.
- The answer of the IdP is not read; the browser is sent to the Redmine home page (Redmine is logged out by then).

| Example IdPs | Single logout |
| --- | --- |
| Keycloak | Supported |
| Microsoft Entra ID | Supported |
| Okta | Supported (needs the SP signing certificate) |
| Google Workspace | Not supported (there is no logout URL to register) |


## Linking accounts

The email address sent by the IdP is trusted. If users can set somebody else's address at the IdP without
verification, turn automatic user creation off, or set self-registration to manual activation.

The mapping between SAML identifiers and Redmine users is stored in the database. At login:

1. A stored link logs that user in.
2. If linking by email is on, an active **non-administrator** user whose **primary address** matches is linked.
   Additional addresses, locked or unactivated users and users already linked with the same IdP are excluded.
3. If user creation is on, a new non-administrator user is created.
4. Otherwise the login is refused.

**Administrator accounts are never linked automatically.** Turn on "Users may link their account", log in with the password and link your account
from "SAML sign-in" at the top right of "My account" (other users can do this too). A security notification is emailed to the user when a link is added or removed. The same page removes
the link; the list of all links is under "Administration > SAML linked users".

Enable linking by email only if the IdP guarantees that addresses are correct. If you allow self-registration,
an account registered beforehand with somebody else's address could be linked to them.

### Automatic creation and self-registration

| Redmine "Self-registration" | Created user |
|---|---|
| Account activation by email | Not active; an activation email is sent |
| Manual account activation | Not active; an administrator has to approve |
| Automatic account activation / disabled | Active at once |

Creation fails if there are required user custom fields, or if the name or email address is not sent.

## How it relates to Redmine

- Password login keeps working.
- Locked users cannot log in with SAML either.
- Users with Redmine two-factor authentication are still asked for a code after SAML.
- Password expiry and "must change password at next logon" apply to SAML logins too. Created users have a
  random password, so with password expiry they need "Lost password".

## Not supported

- IdP-initiated single logout (logging out at the IdP does not log out of Redmine)
- Encrypted assertions
- IdP-initiated login. Always start from the Redmine login page
- Importing IdP metadata XML, or several IdPs

## IdP setup

Names in the administration consoles may change. The only IdP it has been tried with is **Keycloak 26.8**
(login, account creation and sudo mode re-authentication).

### Microsoft Entra ID (not tried)

References: [Enable SAML SSO](https://learn.microsoft.com/entra/identity/enterprise-apps/add-application-portal-setup-sso),
[Customize claims](https://learn.microsoft.com/entra/identity-platform/saml-claims-customization),
[SAML token claims](https://learn.microsoft.com/entra/identity-platform/reference-saml-tokens)

1. In the Entra admin center, create your own application under "Entra ID > Enterprise apps".
2. Edit "Single sign-on > SAML > Basic SAML Configuration".
   - Identifier (Entity ID): the SP entity ID
   - Reply URL (Assertion Consumer Service URL): the ACS URL
3. Download **Certificate (Base64)** under "SAML Certificates" and paste it into "IdP signing certificate".
4. Under "Set up", use the **Login URL** as "IdP SSO URL" and the **Microsoft Entra Identifier**
   (`https://sts.windows.net/<tenant ID>/`, including the trailing `/`) as "IdP entity ID".
5. Enter these claim URIs as attribute names.

   | Plugin setting | Value |
   |---|---|
   | Identifier attribute | `http://schemas.microsoft.com/identity/claims/objectidentifier` |
   | Login attribute | blank, or `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` (UPN) |
   | Email | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` |
   | First name | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname` |
   | Last name | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname` |

   The object ID is recommended as identifier because it does not change (the default NameID is the UPN,
   which can). The email claim is only sent for users who have an email address.
6. Assign users under "Users and groups".

The default signing options (signed assertion, SHA-256) are expected to work.

### Okta (not tried)

Reference: [SAML app integration fields](https://help.okta.com/en-us/content/topics/apps/aiw-saml-reference.htm)

1. "Applications > Create App Integration > SAML 2.0".
2. SAML settings:
   - Single sign-on URL: the ACS URL
   - Audience URI (SP Entity ID): the SP entity ID
   - Name ID format: any (with the plugin set to "IdP default")
   - Advanced settings: Assertion Signature **Signed**, Signature / Digest Algorithm SHA-256
3. Attribute statements:

   | Name | Value |
   |---|---|
   | `email` | `user.email` |
   | `firstName` | `user.firstName` |
   | `lastName` | `user.lastName` |

4. Copy the Identity Provider Single Sign-On URL, Identity Provider Issuer and X.509 Certificate from the
   setup instructions shown afterwards.
5. Assign users to the app.

To use something other than the NameID as identifier, send Okta's immutable user ID (`user.id`) as an
attribute and enter its name as "Identifier attribute".

### Keycloak

Reference: [Server Administration Guide - Creating a SAML client](https://www.keycloak.org/docs/latest/server_admin/index.html)

1. "Clients > Create client", choose Client type **SAML** and enter **the SP entity ID as Client ID**.
2. Settings tab:
   - Valid redirect URIs and Master SAML Processing URL: the ACS URL
   - Name ID Format: `persistent`, Force Name ID Format: On
   - Force POST Binding: **On**
   - Sign assertions: **On** (required)
3. Keys tab: if you configured "Signed AuthnRequests", turn **Client signature required** on and import the
   SP certificate (recommended if you use sudo mode re-authentication). Otherwise turn it off.
4. Under "Client scopes > <Client ID>-dedicated > Add mapper", add User Property mappers that send
   `email` / `firstName` / `lastName` under the same SAML Attribute Names.
5. Plugin settings:
   - IdP entity ID: `https://<keycloak>/realms/<realm>`
   - IdP SSO URL: `https://<keycloak>/realms/<realm>/protocol/saml`
   - Certificate: the `X509Certificate` in `https://<keycloak>/realms/<realm>/protocol/saml/descriptor`

### Google Workspace (not tried)

Reference: [Set up a custom SAML app](https://knowledge.workspace.google.com/admin/apps/set-up-your-own-custom-saml-app)

1. In the admin console, "Apps > Web and mobile apps > Add app > Add custom SAML app" (super administrator).
2. Copy the SSO URL, Entity ID and certificate into the plugin.
3. Enter the SP's ACS URL (HTTPS required) and entity ID.
4. The Name ID is the primary email by default. Map Primary email to `email`, First name to `firstName`
   and Last name to `lastName`.
5. Turn the app on under "User access" (it can take a while).

Email addresses can change and be reused; take care if you identify users by NameID (email).

## Troubleshooting

Users see no details. Look for `SAML response rejected` / `SAML login failed` in the Redmine log.

| Log | Check |
|---|---|
| Invalid Signature | The certificate |
| Assertion ... is not signed | Assertion signing at the IdP |
| Doesn't match the issuer | IdP entity ID (including a trailing `/`) |
| Invalid Audience / received at ... instead of | SP entity ID, host name and protocol settings |
| NotBefore / NotOnOrAfter | Server clock, allowed clock drift |
| no pending request matches InResponseTo | More than 10 minutes passed, a resend, or IdP-initiated login |

## Security

- Assertions must be signed. Issuer, Audience, Destination, Recipient and validity period are verified.
- A response is accepted only if the `InResponseTo` in the signed assertion matches an issued, unused request.
  A request can be used once, so replaying a response fails.
- The POST to the ACS URL is cross-site and carries no session cookie (SameSite=Lax). The ACS does not touch
  the session; the next same-site page checks that it is the browser that started the login, then logs in.
- The session is recreated at login, and the return URL goes through Redmine's validation.

## Tests

```sh
bundle exec rails redmine:plugins:migrate RAILS_ENV=test
bundle exec rails redmine:plugins:test NAME=redmine_auth_saml RAILS_ENV=test
```

The tests generate SAML responses signed with a throwaway key.

## License

GNU General Public License version 2 or later (GPL-2.0-or-later)
