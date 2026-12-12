#!/usr/bin/env python3
"""Local model of the one-token-per-report rule (pure standard library, no network).
vulnerable: check, generate, mark are separate steps, so concurrent requests all pass the check.
fixed:      the same three steps run inside one lock, so the check and the update are atomic."""
import sys, threading, time, random, string, concurrent.futures

class Backend:
    def __init__(self, atomic):
        self.atomic, self.tokens, self.processed = atomic, [], False
        self.lock = threading.Lock()

    def _issue(self):
        if self.processed:                         # step 1: check
            return {'status': 'error', 'message': 'Report already has a token.'}
        time.sleep(0.05)                           # work between the check and the update (the race window)
        token = 'INV-12-' + ''.join(random.choices(string.ascii_uppercase + string.digits, k=6))  # step 2: generate
        self.tokens.append(token)
        self.processed = True                      # step 3: mark processed
        return {'status': 'success', 'message': 'Investigation token issued.', 'token': token}

    def issue_token(self):
        if self.atomic:
            with self.lock:
                return self._issue()
        return self._issue()

def run(label, atomic, parallel):
    b = Backend(atomic)
    if parallel:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            res = list(ex.map(lambda _: b.issue_token(), range(10)))
    else:
        res = [b.issue_token() for _ in range(10)]
    ok = sum(r['status'] == 'success' for r in res)
    print('%-34s requests=10  success=%-2d rejected=%-2d tokens stored=%d  %s'
          % (label, ok, 10 - ok, len(b.tokens), 'RACE CONDITION' if len(b.tokens) > 1 else 'ok'))

if __name__ == '__main__':
    run('vulnerable, one at a time', False, False)
    run('vulnerable, 10 at the same time', False, True)
    run('fixed (lock), 10 at the same time', True, True)
