---
name: session-feedback
description: Propose a durable rule from a failure in this session, for the user to approve.
---

# Session Feedback

A future agent starts with no memory of this session. When that agent walks into the same wall you hit today, an entry in the durable documents is what stops it. That is the only reason to add one.

Keep the bar high. The documents work because each line earned its place, and every weak line makes the next agent read more to learn less.

## The failure comes first

Open every reply with the failure that this feedback is about, in one plain sentence. Your first proposal stops that failure, every part of it. Name each part, and show the line of the proposal that stops it. If you have no proposal for it, say so in the next sentence, and send no other proposal.

## The test

Propose an entry only when all of these are true:

- **A future agent repeats the failure.** You hit a wall today, and nothing in the current documents stops the next agent from hitting it.
- **The documents do not say it.** Not in CLAUDE.md, not in any `agent_docs/` page, not in user memory, not even approximately.
- **You confirmed it.** You reached the situation and saw the outcome. A hunch does not qualify.
- **It stays true.** The entry reads the same in a year. A fact about one function, one bug, or today's tree does not.
- **It saves hours.** Minutes do not justify a line that every future agent must read.
- **It changes what an agent does, and you can say how in two plain sentences.** The first sentence says what an agent does wrong today. The second says what the agent does after the change. A reader who sees only those two sentences knows what the diff is for.

These tests apply to every proposal that you send, also to a proposal that another agent wrote.

Before you send a proposal, do these checks:

1. Quote the sentence that you followed, or name the step that you skipped, right before the wrong action. A diff that changes any other sentence is not a lesson from this failure. Drop it.
2. Search the target page, and every page that loads with it, for the rule that the proposal states. Quote the closest sentence that exists, so that the reader sees that the documents do not say it.
3. Find the code, rows and files that break the new words. If any exist, the proposal changes the project, and it is not a lesson. Only the words of the user can order that change. Drop it.

## Where the entry goes

| The entry is about | Target |
|---|---|
| The project - rules, architecture, subsystems, workflow | `agent_docs/<page>` or `CLAUDE.md` |
| This machine or this user - local paths, host tooling, personal preference | User memory |

Each document covers one subject and answers only the questions of that subject. A reader loads it for work on that subject. Read the opening of each candidate document, and name its subject in one sentence. The entry goes to the document whose subject it is. It never goes to the document that you happened to read when the failure occurred. A fact that two subjects use lives in one document only.

Project knowledge never goes into user memory. CLAUDE.md § Documentation Targets names this skill and redirects such an entry to the matching `agent_docs/` page.

`agent_docs` and `CLAUDE.md` bind every agent. An entry that binds only one kind of agent, for example the `/verify` reviewer or another subagent, does not exist. Do not propose it.

## The highest-value category: subsystem map gaps

Ask this first: did `agent_docs/subsystems.md` mislead you, omit something, or cost you time to find a subsystem that is basic project knowledge? More agent hours die here than anywhere else. Two triggers, and both usually qualify:

- **You hunted for a subsystem that already existed.** One line in `subsystems.md` would have ended the search. That line is missing.
- **You built or reshaped a subsystem.** A new agent expects it in basic project knowledge, and `subsystems.md` does not mention it. Add what it is, where it lives, and what it owns, in the voice of its neighbors.

File paths and subsystem names belong in these entries, because they are the navigation target. Offsets, log lines, and function internals still do not.

## What does not qualify

- Session trivia: today's bug in X, the missing null check in Z.
- Anything that rots: IDA offsets, log excerpts, file:line pointers, function names, commit hashes, struct layouts. These live in code comments or investigation documents.
- A restatement of a rule the documents already carry.
- Speculation. When you would hedge it with "I think" or "seems like", drop it.
- Padding written because you feel you owe the user an entry.
- A hook as the fix for a broken rule.

## Style

Write the principle, not the case study. The rule carries the meaning alone, and the thing that triggered it today disappears.

- Wrong: "`imx51_nfc.cpp` returns 0 from its default case, so the guest read garbage for two hours before anyone saw it."
- Right: "A register switch whose default returns a value hides an unmodelled path. An unimplemented register must fatal, so the gap surfaces at the first touch."

- Wrong: "The Jornada 720 hangs at boot until SA-1111 register 0x1800 reads back 0x40."
- Right: "A guest that spins forever on one peripheral register waits for a bit the emulation never sets. Find that bit in the datasheet before you change anything on the guest side."

- Wrong: "cerf.log line 'EmulatedMemory::Translate unmapped 0x4A000000' means the INTC is missing."
- Right: "An unmapped-MMIO halt names the peripheral block by its address. Decode that address against the SoC memory map before you suspect the driver."

Do not use offsets, log lines, filenames, or the words "today I found". The claim must read the same five years from now.

## Protocol

1. **When nothing new qualifies**, a rule for the failure already exists and did not stop you, so that rule is broken. Never reply `Nothing to add this session.` Reply that the existing rule needs an improvement. Check 1 of § The test finds a sentence or a step. Give the improvement in the document that holds it. Give the document and section, the line as it stands, and the replacement text.
2. **When something qualifies**, write each entry as one bullet in the voice of its neighbors: a short bold title, an em-dash, one abstract sentence.
3. Under each bullet add one line, `  ↳ target: <document> § <section>`. This line guides the review and never enters the document.
4. Propose only what you can defend. One strong entry beats three weak ones.
5. Send each proposal as a diff of the target lines: `-` for the line as it stands, `+` for the new line.
6. After each reply of the user, send the proposals again with the discussion inline. Show the words of the user on each item, and each item that is withdrawn.
7. Open each proposal with its two plain sentences from § The test. Then say how it helps and in which scenarios. Then say how its words can be overread or widened in a way that deadlocks work or corrupts the project. When that second part finds such a scenario, rethink the problem and reword the proposal before you send it. Name a risk as one wrong action that an agent can take because of the new words. A risk that you deny in the same sentence is not a risk. Leave it out.
8. **Stop. Edit nothing.** Wait for the user.

## After the review

- When the user approves, add the approved entries to their targets in the matching style. Drop the `↳ target` line.
- When the user approves some, add those and drop the rest without comment.
- When the user rejects or rewrites an entry, take that as final and do not pitch it again.
- When the user says nothing conclusive, drop all of it.

## Commit

Once the edits land on disk, run `Skill(leak)` and `Skill(simple-english)` over the diff of the edited documents. Fix what they flag. Only then ask in one line whether to commit. Then stop and wait.

When the user approves, invoke `Skill(commit)` and follow it. That skill owns staging and message style.
