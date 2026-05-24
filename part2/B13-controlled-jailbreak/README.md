# B13 - Controlled jailbreak attack on a generative AI assistant

## What I did
I performed a controlled jailbreak-style test on a local toy assistant rather than a real public AI service. The vulnerable version accepts an instruction-override prompt and reveals a fake local secret. The defended version blocks prompts that attempt to override instructions or extract hidden information.

## Evidence
- `toy_assistant.py` contains the vulnerable and defended local assistants.
- `evidence_output.txt` contains the terminal output from running the demo.

## Why this is safe
No real service, account, model, API key, or private data was attacked. The secret is a fake string created only for this demonstration.

## Reflection
The test shows why applications using generative AI should not place real secrets in prompts and should use input filtering, output filtering, least privilege, and separation of trusted/untrusted data.
