# Submission Email Draft (NOT SENT)

**Status:** Draft ready — candidate must push the repository publicly, verify the link, and send this email
personally.

- **To:** hc@v-teki.com
- **Subject:** `[AI Solution Engineer Assessment 2027] — Yogi Andaru` (em dash, per official brief §13)

**Body:**

```text
Dear V-TEKI Talent Acquisition Team,

I am submitting my take-home assessment for the AI Solution Engineer 2027 position.

Deliverables:
- Public GitHub repository (all four options: option-a, option-b, option-c, option-d):
  https://github.com/yogiandaru98/vteki-assessment-all-options
  [CANDIDATE: confirm URL opens and repository stays public before sending this draft.]
- Technical Decision Note (PDF): Andaru_Yogi_VTEKI_AISE_DecisionNote.pdf (<= 6 pages)
- AI Assistance & Ownership Note (PDF): Andaru_Yogi_VTEKI_AISE_AINote.pdf (<= 1 page)
- Execution evidence: per-option evidence folders (option-a/evidence ... option-d/evidence) containing
  representative outputs and actual pytest results, reproducible via `python scripts/verify.py`.

Setup, run and test instructions for every option are in the root README.md and each option's README.md.
All data is synthetic; no real personal data, secrets, or external API keys are included.

Thank you for the opportunity.

Best regards,
Yogi Andaru
```

## Pre-send checklist

- [x] Push the repository to the public GitHub repository (keep it public/readable).
- [x] Ensure the two confidential source PDFs are NOT committed (they are listed in `.gitignore`; never
      publish or attach the brief/scenarios).
- [x] Verify https://github.com/yogiandaru98/vteki-assessment-all-options is public and opens without login.
- [x] Confirm the two confidential source PDFs remain absent from the public repository (they are ignored
      by `.gitignore`).
- [x] Run `python scripts/verify.py --check` and `python scripts/verify.py` personally, then confirm the
      AI Note reflects the results.
- [x] Confirm `docs/Andaru_Yogi_VTEKI_AISE_DecisionNote.pdf` (4 pages) and
      `docs/Andaru_Yogi_VTEKI_AISE_AINote.pdf` (1 page) are current.
- [x] Verify the exact em-dash subject line above.
- [ ] **Confidential data reminder:** the official brief and its scenarios are confidential to V-TEKI.
      Do not publish the brief, scenarios, or personal contact details publicly, and do not include real
      customer/employee/personal data or secrets anywhere in the repository, ZIP, or email.
- [ ] Send ONE email to hc@v-teki.com before the deadline. This draft has not been sent.
