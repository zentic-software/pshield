<!--
SPDX-FileCopyrightText: 2026 Zentic Software Inc.
SPDX-License-Identifier: LicenseRef-Zentic-Proprietary
-->

# Site copy rules

These rules are for AI agents that write or edit copy on the pshield site: the MDX under `content/`, and the
user-visible strings in `app/` and `components/`. Apply all of them to every change. `make lint` checks only the
punctuation rule, so review the rest yourself before finishing.

## Reader

- The reader knows Linux well: namespaces, bind mounts, unix sockets, systemd. Never explain Linux.
- The reader knows nothing about pshield and may land on any page from a search. Always explain pshield.
- Describe every pshield term, component, and YAML key in plain words before its first use on a page. Name the key after
  the description, never before it. Explain each YAML example in prose right after it.
- The reader is evaluating a security tool. Give facts that let them judge it, not reasons to like it.

## Voice

- Lead with the point. The first sentence of a page or section says what the thing is or does.
- Write in the third person about the system: "The sandbox unshares the network namespace."
- Use the second person only for instructions: "Copy the vendor profile and edit the copy."
- No first person: no "we", "our", or "let's".
- Keep sentences between 15 and 25 words. Split any sentence longer than about 30 words.
- No inline bold or italics in docs prose.
- No "not X, it is Y" contrasts. State what is true.
- No exclamation marks, no emoji, and no rhetorical questions outside headings.

## Vocabulary

| Do not write                                      | Write instead                      |
| ------------------------------------------------- | ---------------------------------- |
| blazing fast, lightning, seamless, frictionless   | the actual measurement, or nothing |
| simply, just, easily, obviously                   | delete the word                    |
| powerful, robust, enterprise-grade, best-in-class | what it does                       |
| revolutionary, game-changing, next-generation     | delete the sentence                |
| It's important to note that…                      | delete the preamble, keep the note |
| In order to                                       | To                                 |
| leverage, utilize                                 | use                                |

"Simply" and "just" tell a reader who is stuck that their problem is trivial, so they never appear.

The one exception is "effortless" in the landing-page hero. It is banned everywhere else, including all of
`content/docs/`.

## Punctuation

No semicolons and no em dashes in site copy: prose, headings, table cells, callouts, frontmatter, and the user-visible
strings in `app/` and `components/`. En dashes are out too, so write a range as `1024-65535` or "15 to 25".

Rewrite the sentence so it reads naturally without the character. Split it, or use a comma, a colon, or parentheses. Do
not swap in a hyphen and leave the sentence as it was.

Code blocks, inline code, and source comments are exempt, because a `;` in a shell command is syntax.

## Structure

- Conceptual pages use question-form headings. Reference pages use noun headings, because readers scan them for a field
  name.
- The overview (`content/docs/index.mdx`) opens with what pshield is, then `Why pshield?`, then
  `How does pshield work?`. Keep that order: the reason for a sandbox has to come before the mechanism.
- The end-to-end flow has three named steps: Merge, Sandbox, Enforce. Use those words, in that order, wherever the flow
  comes up.
- Every page ends with a `Where to go next` list. Each entry has a half-sentence saying why the reader would go there.
- A section longer than about six paragraphs becomes two sections.

## Technical content

- State limitations openly, in their own section, at normal size, as the overview's `What it does not do` section does.
  pshield is a security boundary, and a reader who overestimates a boundary is worse off than one who never had it.
- Explain the mechanism instead of giving reassurance. Say why a property holds, never only that it is secure:

  > Reading `~/.ssh/id_rsa` fails with `ENOENT`. No permission check is involved, because the file is absent from the
  > mount namespace.

- Show real output: log lines, error messages, and exit behaviour, copied from the real formats. Readers match output
  against the page.
- Name file paths in full: `/etc/pshield/npm.yaml`, never "the configuration file".
- Never document a config option from memory. Check it against the references listed in the repository's `AGENTS.md`.

## Callouts

There are three kinds. Use them sparingly: readers skip callouts on a page that has four.

- `note`: an aside that would break the flow of the paragraph.
- `warning`: a mistake that will cost the reader time.
- `security`: a statement about the trust boundary, where being wrong is dangerous rather than inconvenient. About one
  per page.

## Formatting

- Prettier runs from the repository root with `printWidth: 120` and `proseWrap: always`. `make fmt` applies it, and
  `make lint` checks it along with the punctuation rule.
- Headings are in sentence case.
- Tag every code block with its language, so shiki highlights it.
- Use a table for more than three parallel facts, and prose for fewer.
- Frontmatter has exactly two fields. `title` is a short noun phrase. `description` is one declarative sentence that
  appears as the `<meta>` description, the search-result subtitle, and the subtitle under the H1, so write it to read
  well on the page.
- Always double-quote both frontmatter values. An unquoted value that contains `: ` parses as a nested YAML mapping and
  fails the build with `bad indentation of a mapping entry`. If a value needs a literal `"`, single-quote the whole
  value.
