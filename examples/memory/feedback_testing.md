---
name: feedback_testing
description: Run the full test suite before every push
type: feedback
---

Always run the full test suite before pushing: `python -m unittest discover -s tests`.
A push that fails CI costs the user a round trip.
