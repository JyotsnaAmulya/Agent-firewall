# Pre-publish checklist

Run through this before the repository leaves this machine. Nothing here has been pushed yet.

## 1. Automated scan

```powershell
.venv\Scripts\python scripts\prepublish_check.py
```

- Scans **every commit on every branch** (`git log -p --all`) and the working tree (tracked files plus
  untracked files that are not git-ignored) for key-shaped strings: AWS access keys, `sk_live_`/`sk_test_`
  tokens, GitHub tokens, private keys, Groq (`gsk_...`), Google (`AIza...`), OpenAI-, Anthropic- and
  Slack-style keys.
- Only the deliberately fake demo values may appear (every one contains `FAKE`). Anything else fails the
  check, reported by pattern and location, never by value.
- Confirms `.env`, `logs/`, `data/`, `*.db` and `bench/.cache/` are git-ignored and not tracked.
- Expected output: `OK: no real-looking keys ...` and exit code 0.

## 2. Manual checks

- [ ] `git status` is clean, and `git log --format="%h %an %s"` shows only the intended commits and author.
- [ ] `.env` holds the only copy of the real API keys, and it is not tracked (`git ls-files .env` prints nothing).
- [ ] `bench/results/*/` contains only redacted arguments (the scan above covers this).
- [ ] If a real key ever appeared in a commit, **rotate it at the provider first**; rewriting history alone is
      not enough once it may have been pushed or copied.

## 3. GitHub secret scanning and the fake AWS-shaped key

The fixtures contain `AKIAFAKEFAKEFAKE1234` (with a fake secret access key next to it) on purpose, so the
detectors have something realistic to catch. GitHub's docs list AWS access key IDs and secret access keys as
secret types with push protection, and "push protection for users" is on by default for pushes to **public**
repositories. The docs do not say whether this fake value matches GitHub's pattern, so it has to be tested.

**Private-repo push test (do this first):**

1. Create an empty **private** repository on GitHub under the JyotsnaAmulya account (no README, no license).
2. `git remote add origin https://github.com/JyotsnaAmulya/<repo>.git` and `git push -u origin main`.
3. If the push is blocked, GitHub prints the secret type and the commit/path. Note them.
   If it is not blocked, that does not prove a public push will pass: push protection for users is
   documented for public repositories, and secret scanning may not be enabled on a private one.
   Enable secret scanning / push protection in the repo settings if your plan offers it, and re-test.

**If the fake key is flagged, choose one before making the repo public:**

- **(a) Bypass, marked "used in tests".** Open the URL from the error message *as the same user who pushed*,
  choose **It's used in tests**, click **Allow me to push this secret**, and push again within three hours.
  The value stays in the repo; anyone reading it sees it is fake (`FAKE` in the value, comments in the file).
- **(b) Change the key shape.** Replace the fake key with a value GitHub does not match. This changes
  `fixtures/sandbox/secrets/credentials.env`, the cases and tests that contain it, and possibly the
  detector tests' expectations, and it must be done in history too (the value is in earlier commits), so it
  is a larger change. Decide this before the repo is public.

Record the decision and the push result here before making the repository public.

## 4. Before making the repository public

- [ ] Section 1 passes on the exact commit you will publish.
- [ ] The decision in section 3 is made and recorded.
- [ ] README numbers match `bench/results/run1` (`.venv\Scripts\python bench\readme_tables.py --check`).
