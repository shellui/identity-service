"""English and French copy for the OAuth method picker and confirmation page."""

from __future__ import annotations

from django.http import HttpRequest

from apps.authapi.desktop_return import desktop_return_language

_COPY = {
    'en': {
        'method_title': 'Choose sign-in method',
        'method_heading': 'Choose a sign-in method',
        'method_lead_many_before': 'Pick how you want to sign in to',
        'method_lead_many_after': ". You'll continue to that provider next.",
        'method_lead_one_before': "You'll sign in to",
        'method_lead_one_after': 'using the method below.',
        'continue_with': 'Continue with {label}',
        'method_hint': (
            'Configured for this organization only. Other companies may offer different methods.'
        ),
        'confirm_title': 'Confirm sign-in',
        'confirm_heading': 'Confirm your account',
        'confirm_lead_before': 'You are signing in to',
        'confirm_lead_after': '. Continue only if this is the account you want.',
        'via': 'via {provider}',
        'continue_as': 'Continue as {name}',
        'use_another': 'Use another {provider} account',
        'methods_title': 'Sign-in methods',
        'current': 'Current',
        'use_instead': 'Use {label} instead',
        'github_hint': (
            'To pick a different GitHub account, sign out at github.com first, '
            'then choose "Use another {provider} account".'
        ),
    },
    'fr': {
        'method_title': 'Choisir une méthode de connexion',
        'method_heading': 'Choisissez une méthode de connexion',
        'method_lead_many_before': 'Choisissez comment vous connecter à',
        'method_lead_many_after': '. Vous continuerez ensuite vers ce fournisseur.',
        'method_lead_one_before': 'Vous vous connecterez à',
        'method_lead_one_after': 'avec la méthode ci-dessous.',
        'continue_with': 'Continuer avec {label}',
        'method_hint': (
            "Configuré pour cette organisation uniquement. "
            "D'autres entreprises peuvent proposer d'autres méthodes."
        ),
        'confirm_title': 'Confirmer la connexion',
        'confirm_heading': 'Confirmez votre compte',
        'confirm_lead_before': 'Vous vous connectez à',
        'confirm_lead_after': ". Continuez seulement si c'est le compte que vous voulez.",
        'via': 'via {provider}',
        'continue_as': 'Continuer en tant que {name}',
        'use_another': 'Utiliser un autre compte {provider}',
        'methods_title': 'Méthodes de connexion',
        'current': 'Actuel',
        'use_instead': 'Utiliser {label} à la place',
        'github_hint': (
            'Pour choisir un autre compte GitHub, déconnectez-vous d\'abord sur github.com, '
            'puis choisissez "Utiliser un autre compte {provider}".'
        ),
    },
}


def oauth_page_copy(request: HttpRequest | None) -> tuple[str, dict[str, str]]:
    lang = desktop_return_language(request)
    return lang, dict(_COPY.get(lang) or _COPY['en'])
