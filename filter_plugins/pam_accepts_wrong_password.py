"""Garde-fou : une pile PAM ne doit jamais accepter un mauvais mot de passe."""

import itertools
import re

SIMPLE_CONTROLS = {
    'required': {'success': 'ok', 'ignore': 'ignore', 'default': 'bad'},
    'requisite': {'success': 'ok', 'ignore': 'ignore', 'default': 'die'},
    'sufficient': {'success': 'done', 'default': 'ignore'},
    'optional': {'success': 'ok', 'default': 'ignore'},
}

# Ne vérifient pas le mot de passe : réussissent même s'il est faux
ALWAYS_SUCCESS = {'pam_permit.so', 'pam_env.so', 'pam_faildelay.so', 'pam_cap.so', 'pam_group.so', 'pam_nologin.so'}
# Dépendent du compte : les deux réponses sont essayées
CONDITIONAL = {'pam_succeed_if.so', 'pam_localuser.so', 'pam_usertype.so', 'pam_listfile.so'}


def _actions(control):
    if control.startswith('['):
        return dict(re.findall(r'(\w+)=(\w+)', control))
    return SIMPLE_CONTROLS.get(control)


def _result(entry):
    """Réponse du module quand le mot de passe est faux (None : dépend du compte)."""
    module = entry['module'].rsplit('/', 1)[-1]
    if module == 'pam_faillock.so':
        # authfail compte l'échec et répond "ignore", preauth et authsucc réussissent si le compte n'est pas verrouillé
        return 'ignore' if 'authfail' in entry.get('args', []) else 'success'
    if module in CONDITIONAL:
        return None
    return 'success' if module in ALWAYS_SUCCESS else 'error'


def _run(stack, results):
    """Même algorithme que libpam (_pam_dispatch_aux). True si la pile réussit."""
    positive, negative, success = False, False, False
    i = 0
    while i < len(stack):
        result, actions = results[i], _actions(stack[i]['control'])
        i += 1
        if actions is None:  # include, substack : contenu inconnu
            continue
        action = actions.get(result, actions.get('default', 'bad'))
        if action == 'reset':
            positive, negative, success = False, False, False
        elif action in ('ok', 'done') or action.isdigit():
            if not negative and (not positive or success) and result != 'ignore':
                positive = positive or not action.isdigit() or result == 'success'
                success = result == 'success'
            if action == 'done' and positive:
                break
            if action.isdigit():
                i += int(action)
                if i > len(stack):
                    return False
        elif action in ('bad', 'die'):
            negative, success = True, False
            if action == 'die':
                break
    return positive and success and not negative


def pam_accepts_wrong_password(entries):
    """True si la pile auth réussit alors que tous les modules d'authentification ont refusé."""
    stack = [e for e in entries or [] if e['type'].lstrip('-') == 'auth']
    choices = [[r] if r else ['success', 'error'] for r in (_result(e) for e in stack)]
    return any(_run(stack, combination) for combination in itertools.product(*choices))


class FilterModule(object):
    def filters(self):
        return {'pam_accepts_wrong_password': pam_accepts_wrong_password}
