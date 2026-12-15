# The 5-minute Warden demo

The ARCHITECTURE §10 scenario, told for an audience. One terminal and one browser.

**Before you start** (a few minutes before):
```bash
make up                          # wait until `make ps` shows everything Up
make demo MODEL=scripted         # dry run; approve as marko when asked
```
Open these browser tabs: Console http://localhost:8000/console (not logged in yet),
Mailpit http://localhost:8025 and Jaeger http://localhost:16686.
With a GPU, `ollama pull qwen2.5:7b-instruct` and use `make demo` (real model) instead.

---

### 0:00 The problem (30 s)
> "Agents can now send e-mail, query customer data and call APIs. The model decides what to
> try, but who decides what is *allowed*? Warden's answer: **the model proposes, policy
> decides, people own the rules.**"

### 0:30 An agent does real work (60 s)
Run `make demo MODEL=scripted` (or `make demo`).
> "anita, an analyst, asks the finance assistant to e-mail the Q3 EU customer list to a partner."

Point at step 1: `query_customers executed`.
> "Reading customers is fine for an analyst, so OPA allowed it. The agent never touched the
> database itself: it *proposed* the call to the Action Gateway."

### 1:30 Policy stops the risky part (45 s)
Point at `send_email pending (personal data leaving the organisation)`.
> "The guardrails found personal data in an e-mail to an outside domain. The rules say a
> manager must approve that. The agent's graph is now paused, and nothing has been sent."

### 2:15 A human decides (45 s)
In the Console, log in as **marko** / `change-me-dev` → Approvals.
> "marko sees exactly what will be sent and why it was held. The approval is bound to these
> exact parameters: change a recipient afterwards and the approval is void."

Click **Approve**. The terminal continues; show the e-mail in Mailpit.

### 3:00 Everything is evidence (45 s)
Click the console trace link from step 4 (or open it in Jaeger).
> "One trace from the agent's request to the e-mail: proposal, guardrails, policy decision,
> hold, approval, execution. Every step is also in a signed, hash-chained audit log."

### 3:45 The kill switch (45 s)
Point at step 5: `suspend-to-block: ~200 ms`.
> "sara, our governance admin, suspends the agent. Its very next call is denied, in well under
> a second, and Keycloak won't give it a new token. Its pending approvals expired too."

### 4:30 Tamper evidence (30 s)
Point at step 6: `BROKEN at seq …`.
> "Even a database superuser who edits one audit row is caught: the chain no longer verifies.
> And for the auditors…"

In the Console, log in as **olli** (auditor) → **Reports** → PDF.
> "…a compliance report mapped to the EU AI Act and ISO 42001, built from that same log, which
> says whether its own evidence is intact."

### 5:00 Close
> "Vendor-neutral, open source, runs on a laptop and moves to Kubernetes. Agents get an owner,
> a policy, a human in the loop, a kill switch and a tamper-evident record."

---

**Record it as a GIF:** install [vhs](https://github.com/charmbracelet/vhs), then `make demo-gif`
writes `docs/demo.gif` (scripted model, auto-approve).
**If something fails:** the demo prints the step and the server's answer. `make ps` and
`make logs` show which service is unhappy.
