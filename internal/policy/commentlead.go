// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import "bytes"

// CommentLead returns the text of a YAML file that holds only comments and
// blank lines, newline-terminated, so an editor can keep it in front of the
// content it writes. yaml.v3 parses such a file as an empty document and drops
// its comments, so an editor that starts from an empty node would otherwise
// erase them. Call it once the document has parsed empty. Blank input yields
// nil.
func CommentLead(data []byte) []byte {
	lead := bytes.TrimRight(data, " \t\r\n")
	if len(bytes.TrimSpace(lead)) == 0 {
		return nil
	}
	// Full slice expression: appending to the result must copy, never write
	// into data's backing array.
	return append(lead[:len(lead):len(lead)], '\n')
}
