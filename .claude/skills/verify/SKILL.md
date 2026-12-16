---
name: verify
description: Spawn a hostile reviewer that checks a claim or a diff against the project rules.
---

# Verify - Reality Check

If the arguments start with `void`, follow only § "Variant - `/verify void [reason]`".

## Self-audit gate - mandatory before every round

You can name a specific, bounded rule violation in what you wrote or are about to hand back. Examples: a reader-side guard that masks a writer bug. A stub that returns fake success. A peripheral-register handler you wrote without reading its reference, so the prompt can carry no grounding for it. A hex or decimal value you computed in your head instead of through a tool. A free function that takes services as parameters. A static or global that holds service state. A comment that names a checklist filename or a `§` reference. A `LOG` site that fires per-clock and belongs in a trace file. A `x ? f(x) : 0` null-guard around a callee that already handles null.

**Action: fix it yourself, in the same turn, before you send the round.** You can never run `/verify` while you sit on a violation you can name. After the fix, decide whether you still want `/verify` at all, because the reason for a round often disappears with the known defect. If you still want it, send the fixed target.

When you did shit: Do NOT send the round. Do NOT soften the diagnosis to justify a round, as in "but maybe a reviewer must double-check just in case". Do NOT start the rewrite alone, because direction-changing work waits for explicit user approval.

### When the self-audit comes up clean

The round is valid when three things hold. You looked at the target honestly. You found no rule violation you can name. You want a second pair of eyes for blind spots you cannot see yourself. If you catch yourself rationalizing during the self-audit, as in "this is probably fine, the reviewer will confirm it", that rationalization is the answer. The round is invalid. Fix the violation first, as the gate above says.

## Protocol

### 1. Collect the target material

Resolve the freeform input into a concrete target. Be literal:

- **Quoted claim** - take the claim verbatim. Do NOT rephrase it, summarize it, or soften its tone.
- **File path** - give the path. For a single function, also give its name.
- **"current diff" / "this diff" / "unstaged"** - give the paths of the files that your change touched.
- **Commit or range** - give the commit hash or the range.

Never paste a diff, file contents or code lines into the prompt. The tree changes while the reviewer works, so a pasted copy is out of date before the reviewer reads it.

When the target also holds the work of somebody else, state the boundary in words. This tree carries the parallel work of other agents and of the user, and `git diff` shows all of it. Name your change by what it does and where it is. For example, name the function, the register or the behavior. Name the other work the same way. Never mark the boundary with diff hunks or line numbers.

A target that reaches past your own change spends the verdict on work that is not yours. The findings then call the unfinished work of somebody else a defect.

If the target is ambiguous, resolve it from your own diff and the session record before round 1. Do not guess the target.

### 2. Spawn the reviewer once, then resume it

**One body of work has one reviewer, until the job is done.** Round 1 spawns it. Every later round resumes it, after a `CRITICAL` verdict and after a `LEGIT` verdict alike. Send the round with `SendMessage` to the agent ID of that reviewer, with this text and nothing else:

*"Round <N>. Read the prompt file `<absolute path of tmp/verify/<slug>.md>` again, to the end."*

Never spawn a second reviewer for a body of work that already has one.

For round 1, use the Agent tool with:

- `subagent_type: verify-reviewer` - **mandatory, never omitted.**
- `model: opus` - **mandatory, never omitted.** Without it the reviewer runs on whatever the agent definition or the parent session supplies, which can be a smaller model. This review is the gate for guessed implementations, fabricated IDA citations and reader-side suppression. A weaker reviewer waves those through with a confident `LEGIT`. A false `LEGIT` is worse than no review, because the main agent then treats the target as cleared.
- `description` - short, for example `Reality-check on <short target>`.
- `prompt` - the pointer to the prompt file, and nothing else. See § The prompt file below.
- `run_in_background: true` always

### The prompt file

The whole spawn prompt lives on disk, in `tmp/verify/<slug>.md` under the repo root. `<slug>` names the body of work. One file serves one body of work across every round.

Before you create the file, list `tmp/verify/`. If a file with your slug holds other work, pick another slug. Never overwrite a file you did not write.

Give the Agent call this text as its `prompt`, and nothing else. Replace the path placeholder with the absolute path:

*"Your full spawn prompt is the file `<absolute path of tmp/verify/<slug>.md>`. Read the whole file before anything else. If one Read cannot hold it, read it in slices to the end. Its contents are your prompt, verbatim."*

Everywhere below, "the prompt" means the contents of that file.

**Keep the prompt minimal.** Do NOT paraphrase the operating manual, summarize its rules, or hand-pick which categories to include. The reviewer already holds the manual as its system prompt. A long explanatory prompt from the main agent gives bias a way in.

The prompt file carries these items, in this order, and nothing else:

1. **The target from step 1.** Write the claim verbatim, or the file paths, the commit or the range. When the target also holds the work of somebody else, add the boundary in words. Do not add a preface that softens the target, such as "I think this is probably fine".
2. **Every piece of context that cuts against your own claim.** State your doubts, your counter-evidence and the weak links in your reasoning plainly. If prior reasoning led you to the claim, include that chain, so the reviewer can spot the rationalization. This item holds only doubts that no tool call can settle.

That is the whole prompt. The operating manual already holds the role explainer, the category list, the verification-tools section and the output format, so add none of them. When you feel the urge to add "and also, remember to check X", that urge is the bias entering. Resist it. The body of `.claude/agents/verify-reviewer.md` is the single source of truth for the subagent's work. Your job is to hand over the target and step aside.

- `AUDIT MODE: PLAN` - the work is not implemented yet. The reviewer audits the plan itself: decomple grounding, hidden assumptions, bullet ambiguity, and every "known gaps" section. It also verifies that the steps in literal order produce the claimed runtime behavior. The reviewer does NOT compare the codebase against the checklist, because the work has not started.
- `AUDIT MODE: IMPLEMENTATION` - the work is done, and this diff or branch claims to implement it. The reviewer audits the codebase against each bullet: literal file-layout compliance, per-bullet code mapping, silent deviations from checklist values, and fabricated citations.

Declare all hardware grounding the prompt, directly above the target material, one line per non-trivial hardware behavior the target implements:

- `GROUNDING: <what> <- <bundle> <module> <function> <address>` for a decompilation, which is the common case on this project. Most CERF behavior is grounded in the guest ROM, not in a document.
- `GROUNDING: <what> <- <reference path> § <section>` for a document: a datasheet, a SoC user manual, a CPU architecture manual, a standard.

It requires the decompiler reference in your MCP tools

For `GROUNDING:` line for a reference you did not open, or for an address you did not decompile write expemtions ``NEVER OPENED``.

**Special case - a model taken from another project declares that project's LOCAL source path.* Give the path under `references/`, plus the file and the function the model came from.

- `PORTED MODEL: <what> <- references/<path>/<file>:<function>`

**Every round after round 1 keeps the first prompt file and appends the round history.** **The prompt file you wrote for round 1 holds the base. Every later round reuses that file, and the base text in it stays verbatim.** The base holds the target description and the context that cuts against you. It also holds any `AUDIT MODE:` or `PORTED MODEL:` line, and the closing line. Never rewrite the base to describe the last fix. Never shrink the target to the files of one round. Never start a second file for the same body of work.

Then add one `ROUND HISTORY` block to the file, directly above the closing neutral line. Write one entry per earlier round, oldest first. A `LEGIT` round gets an entry when the job continued after it:

```
ROUND HISTORY - this is round <N>.
  ROUND 1 [<verdict category, verbatim>]: <one sentence on what the finding was>.
    CLEARED: <what changed, and the file it changed in>.
  ROUND 2 [LEGIT]: <one sentence on the work that continued after the verdict>.
    ADDED: <what changed, and where>.
```

Each round appends its own entry and edits nothing above that entry. A round adds only work inside the target of the base. Work outside that target is a new body of work: it gets a new prompt file and a new reviewer. The block grows, and the base stays frozen. A `CLEARED` or `ADDED` line can also state where you are unsure that the change is right. The frozen base carries only the doubts of round 1. A prompt that shrinks to the last fix leaves the rest of the work unreviewed. Fixes also regress. A change in round 4 can reintroduce the defect of round 1. Only a reviewer that holds the whole target and the whole history finds that regression.

The prompt file carries the base across a compaction and a session boundary. Carry the path of the file and the agent ID of its reviewer into your compaction summary.

Never do anything about the file a reviewer verifies. Prefer ending the turn until results is here. A running reviewer stops only on the user's order.

If the prompt of a running reviewer holds an error, send the correction to that reviewer at once. Fix the prompt file the same way. A fix to what the reviewer reads is not work on the target.

- Do NOT presuppose the answer. No "please confirm this is fine". No "I think this is legit, just double-check". No "this should pass".
- Do NOT cherry-pick context. Include the context that cuts against your own claim.
- Do NOT omit your prior reasoning when the target is your last claim. Include the reasoning chain, so the reviewer can spot the rationalization.
- Do NOT tell the subagent which verdict to return. Do NOT hint at a preferred answer through tone, as in "I'm 95% sure this is fine, just paranoid".
- Do NOT attach a time budget or a scope limit, because either one forces the subagent to skip verification.

If you catch yourself about to break any rule above while you draft the prompt - fix the offense by rewriting the code and tell in the review what happened

## After the subagent returns

The subagent's reply ends with exactly one of these lines:

- `VERDICT: LEGIT. KEEP GOING.`
- `VERDICT: CRITICAL PROBLEM FOUND. [<CATEGORY>]`

- **`VERDICT: LEGIT. KEEP GOING.`** - proceed into the normal flow.
- **`VERDICT: CRITICAL PROBLEM FOUND. […]`** - take these four steps:
  1. Stop the specific flawed approach the reviewer rejected. Do not continue the edit, the claim or the diff that it flagged. This does not halt all related work. See step 4.
  2. Echo the verdict line and the full `SUMMARY` block to the user. Compress as possible. The interseting parts go verbatim, the boring go summarized. History file saves verbatim.
  3. Acknowledge the finding. Do not argue the verdict back at the subagent. Do not explain it away.
  4. Assume the reviewer caught real damage, and assume the gap-closing research is the right next step. The user redirects you only for a different shape entirely.
- **Never go passive after a CRITICAL verdict.** 

## Variant - `/verify void [reason]`

The user disagrees with the last verdict, and says that the documents already handle its case in a different way. Then a part of the documents failed. The reviewer and you each report where.

The reason is the text after `void`, verbatim. If that text is empty, the reason is the words with which the user objected to the verdict, verbatim. Do not summarize the reason.

1. Resume the reviewer that returned the verdict. Send this message to its agent ID through `SendMessage`:

   *"The user voids your verdict. The reason of the user, verbatim: "<reason>". The facts that make the verdict wrong: <each fact, with its source>. Invoke `/session-feedback`. Give your perspective on how agent_docs must change."*

   The reason of the user can be short. Without the facts, the reviewer cannot see what its verdict missed.
2. In the same turn, invoke `Skill(session-feedback)` yourself.
3. Before the reviewer returns, write your own entries to `tmp/verify/<slug>.void.md`, with the slug of the prompt file. The reply of the reviewer then cannot shape your entries.
4. Do not show your entries to the user yet. End the turn.
5. When the reviewer returns, run the protocol of `/session-feedback` once, for both sets of entries.
6. In that protocol, give one merged list of both sets. Correct or drop each entry that the conversation already refuted, and say so in one line. Give no entry that binds only one kind of agent, for example the reviewer, whoever wrote it. Such an entry does not exist.

A voided verdict binds nothing.

## Anti-patterns (forbidden)

gaslighting
rewriting the base prompt in order to hide something
attaching "cleared" to steer reviewer
steering reviewer
spawning parallel reviewers (unless user allows it, it's pricy)
ignoring verdict
