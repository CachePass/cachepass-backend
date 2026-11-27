//! Email templates. Links put tokens in the URL *fragment* (`#token=…`) so
//! they are never sent to the webapp's static file server or leaked via
//! `Referer` headers.

use url::Url;

use crate::infrastructure::mailer::Email;

fn link(base: &Url, path: &str, token: &str) -> String {
    let mut url = base.join(path).unwrap_or_else(|_| base.clone());
    url.set_query(None);
    url.set_fragment(Some(&format!("token={token}")));
    url.to_string()
}

/// Verification email for a new account.
pub fn verification(base: &Url, to: &str, token: &str) -> Email {
    Email {
        to: to.to_owned(),
        subject: "Verify your CachePass email address".to_owned(),
        body: format!(
            "Welcome to CachePass.\n\nConfirm your email address by opening this link within 24 hours:\n\n{}\n\n\
             If you did not create an account, you can ignore this message.\n",
            link(base, "verify-email", token)
        ),
    }
}

/// Sent when someone tries to register an address that already has an account.
pub fn already_registered(base: &Url, to: &str) -> Email {
    Email {
        to: to.to_owned(),
        subject: "CachePass sign-up attempt".to_owned(),
        body: format!(
            "Someone tried to create a CachePass account with this email address, but an account already exists.\n\n\
             If this was you, sign in instead: {}\n\nIf you forgot your account password, use \"Forgot password\" \
             on the sign-in page. If this was not you, no action is needed.\n",
            base.join("login").unwrap_or_else(|_| base.clone())
        ),
    }
}

/// Password reset email.
pub fn password_reset(base: &Url, to: &str, token: &str) -> Email {
    Email {
        to: to.to_owned(),
        subject: "Reset your CachePass account password".to_owned(),
        body: format!(
            "A reset of your CachePass ACCOUNT password was requested. Open this link within 30 minutes:\n\n{}\n\n\
             Important: this resets the password you use to sign in. It does NOT reset your master password, \
             and it cannot decrypt your vault. If you have lost your master password, your vault data cannot \
             be recovered.\n\nIf you did not request this, ignore this message; your password is unchanged.\n",
            link(base, "reset-password", token)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_use_fragments() {
        let base = Url::parse("https://vault.example.com/").ok();
        let email = base.map(|b| verification(&b, "a@example.com", "TOKEN"));
        assert!(email.is_some_and(|e| e.body.contains("https://vault.example.com/verify-email#token=TOKEN")));
    }
}
