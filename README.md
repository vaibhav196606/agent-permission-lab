# Agent Permission Lab

A small, experimental, AI-assisted workshop prototype about fail-closed authorization for tool-using AI assistants. It is a **synthetic local teaching lab**, not a vulnerability disclosure, evaluated production system, or claim of novel research. The initial code and tests were generated with OpenAI assistance; the proposed presenter must independently review and validate the material before presenting. No Microsoft or Oracle code or data is included.

## Run

Python 3.10+, standard library only, no credentials, network, external model, or paid services.

```sh
python3 lab.py
python3 -m unittest -v
```

For Windows, use `py -3` in place of `python3`.

## Threat model

Untrusted model output can suggest a typed operation, and synthetic document text can contain instructions. Neither can grant authority. The trusted host supplies the actor identity and simulated confirmation; the gateway checks action and resource authorization on every operation, plus a destination allowlist and a short-lived single-use approval bound to the exact actor and request for sharing. The local audit stores only operation class, decision and reason. No real messages or files are sent.

## Workshop plan (90 minutes)

- 0–15: Map trust boundaries and define the permitted actions.
- 15–35: Read the policy gate; compare allowed and denied resource requests.
- 35–55: Add tests of missing, mismatched, expired and replayed approvals.
- 55–75: Trace synthetic untrusted text through the read and action paths; verify that it cannot supply authorization.
- 75–90: Inspect audit records and discuss production hardening and limitations.

## Limitations

The lab uses a mock host and no live LLM; it does not establish prompt-injection resistance, measure model behavior, or replace a real security review. Tokens, identity, revocation and audit retention are deliberately simplified. Production work would require authenticated identity, durable and atomic approval consumption, consistent policy enforcement, schema validation, secure storage and expiry cleanup, and independent review. The simulation runs in one process and is not hardened for untrusted code.

## Initial automated check

The initial prototype was run locally with Python 3.12; all 14 included unit tests passed. These checks show the behavior of the synthetic gateway under the specified test inputs, not independent human validation or evidence about any real-world AI system.
