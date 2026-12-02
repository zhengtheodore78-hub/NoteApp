# Class 13 Lab — Count the tries (brute force & rate limiting)

**Student Name:** Zheng Yuxiang
**Student ID:** 2023903113
**Date:** December 2, 2026
**Course:** Computer Security — EPITA
**Target flaw:** #5 — no rate limiting on /login

---

## The two ideas
1. **Count the wrong tries, then say "wait".** A wrong password costs the
   attacker nothing, so she sends thousands. The server counts the wrong tries
   and, after a few, stops checking for one minute.
2. **Slow is not stopped.** A counter does not make a weak password strong — it
   makes guessing slow and visible, which buys time for a human to notice.

## Part 1 — Two ways to guess (attack works, nobody stops it)
- **Brute force** (`guess.py admin passwords.txt`): one account, 200 passwords.
  `FOUND: admin / admin123 after 147 tries, in 1.2 s` — `{200: 146, 302: 1}`.
  The app logged 146 `login failure username='admin'` lines in one second and
  did nothing.
- **Spraying** (`spray.py teach123 users.txt`): one password, 35 names.
  `FOUND: 4 accounts: prof.hopper, prof.knuth, prof.lovelace, prof.turing`
  (`{200: 31, 302: 4}`) — each account saw at most one wrong try, so a
  per-account lock would never trigger.

## Part 2 + 3 — The fix (count per account AND per address)
In `web/app.py`, an in-memory counter of recent wrong tries per key:
```python
MAX_TRIES = 5         # per account...
MAX_TRIES_IP = 20     # ...per address (many people share one address)
WINDOW = 60           # ...in the last 60 seconds
```
Before checking the password, if the account key has >= 5 recent wrong tries OR
the IP key has >= 20, the server returns **429** without looking at the
password. Every wrong try appends a timestamp to both the account and the IP
counter; entries older than 60 s are forgotten.

- **Per account** (`guess.py admin`): tries 1–5 → 200, from try 6 → 429.
  `Answers: {200: 5, 429: 195}`, `Not found` — try 147 (the real password) was
  never even checked.
- **Per address** (`spray.py teach123`): tries 1–20 → 200, from try 21 → 429.
  `{200: 20, 429: 15}`, `FOUND: 0 accounts` — the teachers sit after position 20
  in the list, so the IP counter stopped Eve before she reached them.

Why 20 and not 5 for the address: a whole class can sit behind one IP (NAT), so
the per-address limit must be higher than the per-account limit.

## Part 4 — Proof, and the price
| Check | Result |
|-------|--------|
| real alice login | `302` ✅ (the fix does not block real users) |
| Eve sprays wrong passwords at alice | `guess.py` → `{200: 5, 429: 195}` |
| alice, right password, now blocked | `429` |
| bob (untouched) | `302` ✅ |

**The price (one sentence):** Eve still cannot get in, but by sending five wrong
passwords a minute she can keep the real alice locked out (a denial of service) —
which is why the lock is "wait one minute", not forever.

## Hand-in
```
RATE LIMIT — NotesApp flaw #5 closed
  Attack 1:  admin found after 147 tries, in 1.2 s
  Attack 2:  4 accounts opened with the one password "teach123"
  Fix 1:     counter per account -> guess.py: 200 x 5 , 429 x 195
  Fix 2:     counter per address -> spray.py: FOUND 0 accounts
  Proof:     real alice login -> 302 ; alice right password blocked -> 429 ; bob -> 302
  The price: Eve can lock alice out (DoS) by repeatedly entering wrong passwords,
             so the lock is one minute, not forever.
```

## The deeper lesson
Logging an attack is not the same as stopping it (class 13: "nobody is
counting"). Rate limiting counts the wrong tries and slows guessing to a crawl —
turning a 1-second break-in into hours, and giving a human time to react. It
does not replace strong passwords or MFA; it buys time.
