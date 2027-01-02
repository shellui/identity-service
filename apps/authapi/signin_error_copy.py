"""English and French copy for the unbranded sign-in error page."""

from __future__ import annotations

COPY = {
    'en': {
        'title': "Sign-in didn't finish",
        'go_back': 'Go back',
        'back_to_app': 'Back to the app',
        'noscript': 'Use your browser back control to leave this page.',
        'messages': {
            'invalid_redirect': 'This address cannot be used for sign-in. Start again from the app.',
            'unregistered_scheme': (
                'This app has no registered sign-in scheme. Register a scheme, then start again.'
            ),
            'redirect_not_allowed': (
                'This app cannot receive the sign-in. Check the allowlist, then try again.'
            ),
            'pkce_required': 'The app did not finish the sign-in check. Start again from the app.',
            'invalid_code_challenge_method': (
                'The app sent a sign-in check this service does not accept. Start again from the app.'
            ),
            'invalid_code_challenge': (
                'The app sent a sign-in check this service cannot use. Start again from the app.'
            ),
            'invalid_code_verifier': 'The sign-in check did not match. Start again from the app.',
            'pkce_verification_failed': 'The sign-in check did not match. Start again from the app.',
            'magic_link_expired': 'This sign-in link has expired. Start again from the app.',
            'magic_link_invalid': 'This sign-in link is not valid. Start again from the app.',
            'magic_link_used': 'This sign-in link was already used. Start again from the app.',
            'magic_link_disabled': (
                'Magic link sign-in is off for this company. Use another sign-in method.'
            ),
            'magic_link_staff_disabled': (
                'Staff accounts cannot use a sign-in link. Use the usual sign-in method.'
            ),
            'invalid_oauth_state': 'This sign-in has expired. Start again from the app.',
            'invalid_oauth_callback_method': (
                'This sign-in response used an unsupported method. Start again from the app.'
            ),
            'missing_code': 'The sign-in response was incomplete. Start again from the app.',
            'authorize_company': (
                'This sign-in request is missing a valid company. Start again from the app.'
            ),
            'callback_company': (
                'This sign-in is missing a valid company. Start again from the app.'
            ),
            'provider_disabled': (
                'This sign-in method is not available. Start again from the app and choose another method.'
            ),
            'oauth_client_unavailable': (
                'This sign-in method is not configured. Start again from the app or ask the app owner.'
            ),
            'provider_oauth_misconfigured': (
                'This sign-in method is not configured. Ask the app owner, then start again.'
            ),
            'oauth_signin_failed': 'Sign-in did not finish. Start again from the app.',
            'oauth_identity_failed': (
                'The sign-in provider did not return a usable account. Start again from the app.'
            ),
            'oauth_id_token_invalid': (
                'The sign-in provider returned an identity token this service cannot use. '
                'Start again from the app.'
            ),
            'oauth_subject_mismatch': (
                'The sign-in provider returned account details that do not match. Start again from the app.'
            ),
            'oauth_discovery_invalid': (
                'The sign-in provider configuration could not be trusted. Start again later.'
            ),
            'oauth_email_conflict': (
                'This email is already used by another account. Sign in with the original method.'
            ),
            'invitation_revoked': (
                'This invitation is no longer valid. Ask the company owner for a new invitation.'
            ),
            'token_exchange_failed': (
                'The sign-in provider did not finish the exchange. Start again from the app.'
            ),
            'access_denied': 'This account cannot access the company. Ask the company owner for access.',
            'access_pending': (
                'This account is waiting for access. Ask the company owner, then start again.'
            ),
            'oauth_confirm_missing': (
                'This confirmation is incomplete. Start again from the app.'
            ),
            'oauth_confirm_expired': 'This confirmation has expired. Start again from the app.',
            'oauth_confirm_invalid': 'This confirmation is not valid. Start again from the app.',
            'csrf_failed': 'This form has expired. Reload the page, then send the form again.',
            'rate_limited': 'Too many sign-in attempts. Wait a moment, then start again.',
            'saml_identity_failed': (
                'The identity provider did not return a usable account. Start again from the app.'
            ),
            'saml_company_mismatch': (
                'This identity provider is not configured for the company. Start again from the app.'
            ),
            'default': 'Sign-in did not finish. Go back and start again.',
        },
    },
    'fr': {
        'title': "La connexion n'a pas abouti",
        'go_back': 'Retour',
        'back_to_app': "Revenir à l'application",
        'noscript': 'Utilisez le retour du navigateur pour quitter cette page.',
        'messages': {
            'invalid_redirect': (
                "Cette adresse ne peut pas servir à la connexion. Recommencez depuis l'application."
            ),
            'unregistered_scheme': (
                "Cette application n'a pas de schéma de connexion enregistré. "
                'Enregistrez un schéma, puis recommencez.'
            ),
            'redirect_not_allowed': (
                "Cette application ne peut pas recevoir la connexion. "
                "Vérifiez la liste d'autorisation, puis réessayez."
            ),
            'pkce_required': (
                "L'application n'a pas terminé la vérification de connexion. "
                "Recommencez depuis l'application."
            ),
            'invalid_code_challenge_method': (
                "L'application a envoyé une vérification que ce service n'accepte pas. "
                "Recommencez depuis l'application."
            ),
            'invalid_code_challenge': (
                "L'application a envoyé une vérification incorrecte. "
                "Recommencez depuis l'application."
            ),
            'invalid_code_verifier': (
                "La vérification de connexion ne correspond pas. Recommencez depuis l'application."
            ),
            'pkce_verification_failed': (
                "La vérification de connexion ne correspond pas. Recommencez depuis l'application."
            ),
            'magic_link_expired': (
                "Ce lien de connexion a expiré. Recommencez depuis l'application."
            ),
            'magic_link_invalid': (
                "Ce lien de connexion n'est pas valable. Recommencez depuis l'application."
            ),
            'magic_link_used': (
                "Ce lien de connexion a déjà été utilisé. Recommencez depuis l'application."
            ),
            'magic_link_disabled': (
                'La connexion par lien magique est désactivée pour cette entreprise. '
                'Utilisez une autre méthode de connexion.'
            ),
            'magic_link_staff_disabled': (
                'Les comptes staff ne peuvent pas utiliser un lien de connexion. '
                'Utilisez la méthode de connexion habituelle.'
            ),
            'invalid_oauth_state': "Cette connexion a expiré. Recommencez depuis l'application.",
            'invalid_oauth_callback_method': (
                "Cette réponse de connexion utilise une méthode non prise en charge. "
                "Recommencez depuis l'application."
            ),
            'missing_code': (
                "La réponse de connexion est incomplète. Recommencez depuis l'application."
            ),
            'authorize_company': (
                "Cette demande de connexion n'indique pas d'entreprise valable. "
                "Recommencez depuis l'application."
            ),
            'callback_company': (
                "Cette connexion n'indique pas d'entreprise valable. "
                "Recommencez depuis l'application."
            ),
            'provider_disabled': (
                "Cette méthode de connexion n'est pas disponible. "
                "Recommencez depuis l'application et choisissez une autre méthode."
            ),
            'oauth_client_unavailable': (
                "Cette méthode de connexion n'est pas configurée. "
                "Recommencez depuis l'application ou contactez le responsable."
            ),
            'provider_oauth_misconfigured': (
                "Cette méthode de connexion n'est pas configurée. "
                'Contactez le responsable, puis recommencez.'
            ),
            'oauth_signin_failed': "La connexion n'a pas abouti. Recommencez depuis l'application.",
            'oauth_identity_failed': (
                "Le fournisseur de connexion n'a pas renvoyé de compte utilisable. "
                "Recommencez depuis l'application."
            ),
            'oauth_id_token_invalid': (
                "Le fournisseur de connexion a renvoyé un jeton d'identité inutilisable. "
                "Recommencez depuis l'application."
            ),
            'oauth_subject_mismatch': (
                "Le fournisseur de connexion a renvoyé des informations de compte incohérentes. "
                "Recommencez depuis l'application."
            ),
            'oauth_discovery_invalid': (
                "La configuration du fournisseur de connexion n'a pas pu être vérifiée. "
                'Réessayez plus tard.'
            ),
            'oauth_email_conflict': (
                'Cette adresse e-mail est déjà utilisée par un autre compte. '
                "Connectez-vous avec la méthode d'origine."
            ),
            'invitation_revoked': (
                "Cette invitation n'est plus valable. Demandez une nouvelle invitation "
                "au responsable de l'entreprise."
            ),
            'token_exchange_failed': (
                "Le fournisseur de connexion n'a pas terminé l'échange. "
                "Recommencez depuis l'application."
            ),
            'access_denied': (
                "Ce compte ne peut pas accéder à l'entreprise. "
                "Demandez l'accès au responsable."
            ),
            'access_pending': (
                "Ce compte attend un accès. Contactez le responsable, puis recommencez."
            ),
            'oauth_confirm_missing': (
                "Cette confirmation est incomplète. Recommencez depuis l'application."
            ),
            'oauth_confirm_expired': (
                "Cette confirmation a expiré. Recommencez depuis l'application."
            ),
            'oauth_confirm_invalid': (
                "Cette confirmation n'est pas valable. Recommencez depuis l'application."
            ),
            'csrf_failed': (
                'Ce formulaire a expiré. Rechargez la page, puis envoyez à nouveau le formulaire.'
            ),
            'rate_limited': (
                'Trop de tentatives de connexion. Attendez un instant, puis recommencez.'
            ),
            'saml_identity_failed': (
                "Le fournisseur d'identité n'a pas renvoyé de compte utilisable. "
                "Recommencez depuis l'application."
            ),
            'saml_company_mismatch': (
                "Ce fournisseur d'identité n'est pas configuré pour l'entreprise. "
                "Recommencez depuis l'application."
            ),
            'default': "La connexion n'a pas abouti. Revenez en arrière et recommencez.",
        },
    },
}
