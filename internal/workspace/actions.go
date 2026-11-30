// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
)

// Action is one entry of the top-level actions: map: a command a sandboxed
// tool may ask pshield to run unsandboxed on the host. It is granted by name
// through append.actions or overwrite.actions, at the top level or in a
// commands: rule, and runs only once approved with "sudo pshield workspace
// actions allow", from the root-owned copy made then (actions_store.go).
//
// The fields are a hook's (see Hook), plus PassCallerEnv.
type Action struct {
	Run     HookArgv          `yaml:"run" json:"run"`
	Lock    []string          `yaml:"lock" json:"lock,omitempty"`
	Env     map[string]string `yaml:"env" json:"env,omitempty"`
	Cwd     string            `yaml:"cwd" json:"cwd,omitempty"`
	Timeout string            `yaml:"timeout" json:"timeout,omitempty"`
	// PassCallerEnv lays the sandboxed caller's environment over the user's.
	// Off by default: the caller could then choose BASH_ENV, LD_PRELOAD, or
	// PATH, and so run any code on the host.
	PassCallerEnv bool `yaml:"pass_caller_env" json:"pass_caller_env,omitempty"`

	file string // the config file the action is in, for messages
}

// maxActionTimeout is higher than maxHookTimeout: an action is typically a
// long job (an image build), where a hook prepares a command.
const maxActionTimeout = 24 * time.Hour

var actionNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Hook returns the action as a hook, for the code the two share.
func (a *Action) Hook() Hook {
	return Hook{Run: a.Run, Lock: a.Lock, Env: a.Env, Cwd: a.Cwd, Timeout: a.Timeout}
}

// File returns the config file the action was read from.
func (a *Action) File() string { return a.file }

// Locks returns the action's lock set, sorted, by the rules of
// CommandRule.Locks.
func (a *Action) Locks(root string) []string {
	return lockSet(root, nil, []Hook{a.Hook()})
}

// ScriptPath returns the workspace-relative path of the script the action
// runs, when run[0] is exactly {locked:PATH}.
func (a *Action) ScriptPath() (string, bool) {
	if len(a.Run) == 0 {
		return "", false
	}
	refs, err := lockedRefs(a.Run[0])
	if err != nil || len(refs) != 1 || a.Run[0] != lockedPrefix+refs[0]+"}" {
		return "", false
	}
	return refs[0], true
}

// validateActions checks a file's actions: map.
func validateActions(p string, actions map[string]*Action) error {
	for _, name := range sortedActionNames(actions) {
		where := fmt.Sprintf("%s: actions.%s", p, name)
		if !actionNameRe.MatchString(name) {
			return fmt.Errorf("%s: the name must match %s", where, actionNameRe)
		}
		a := actions[name]
		if a == nil {
			return fmt.Errorf("%s: run: needs a command", where)
		}
		h := a.Hook()
		if err := validateHookTimeout(&h, maxActionTimeout); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		// A hook's program is only checked at launch. An action can be called
		// at any time, so an unlocked file in the tree would let the sandbox
		// rewrite what runs and then ask for it.
		// Unlike a hook, not even .pshield/ is exempt: run it as {locked:PATH}.
		root := filepath.Dir(filepath.Dir(p))
		if _, in := workspacePath(a.Run[0], root); in {
			return fmt.Errorf("%s: run: %q is in the workspace and not locked, so a sandbox could change what runs; use %sPATH}", where, a.Run[0], lockedPrefix)
		}
		a.file = p
	}
	return nil
}

// checkActionGrants rejects a grant of an action no file defines. It runs on
// the merged config, since a definition may be in another file.
func (c *Config) checkActionGrants() error {
	for _, ns := range c.sections() {
		for _, name := range ns.s.Actions {
			if c.Actions[name] == nil {
				return fmt.Errorf("%s: %s.actions: %q is not defined in the actions section", c.path, ns.name, name)
			}
		}
	}
	return nil
}

func sortedActionNames(actions map[string]*Action) []string {
	names := make([]string, 0, len(actions))
	for name := range actions {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ActionNames returns the defined actions' names, sorted.
func (c *Config) ActionNames() []string { return sortedActionNames(c.Actions) }

// EffectiveActions returns the actions a run gets from its layers (the
// workspace config, then the matched rule's sections, as for Apply): an
// overwrite replaces what earlier layers granted and an append adds to it.
func EffectiveActions(layers ...*Config) []string {
	var names []string
	for _, l := range layers {
		if l.Overwrite.Actions != nil {
			names = appendUniqueString(nil, l.Overwrite.Actions...)
		} else {
			names = appendUniqueString(names, l.Append.Actions...)
		}
	}
	return names
}

// EveryCommand stands for a workspace-wide grant among an action's grants.
const EveryCommand = "*"

// ActionGrants returns who may call the action, sorted: EveryCommand for a
// top-level grant and each pattern of a rule that grants it.
func (c *Config) ActionGrants(name string) []string {
	var out []string
	for _, list := range [][]string{c.Append.Actions, c.Overwrite.Actions} {
		for _, n := range list {
			if n == name {
				out = appendUniqueString(out, EveryCommand)
			}
		}
	}
	for i := range c.Commands {
		r := &c.Commands[i]
		for _, list := range [][]string{r.Append.Actions, r.Overwrite.Actions} {
			for _, n := range list {
				if n == name {
					out = appendUniqueString(out, r.Match...)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// ActionHash identifies an action for approval: the SHA-256 of the canonical
// JSON of its name, definition, and grants, so a change to who may call it is
// a change to what was approved.
func (c *Config) ActionHash(name string) string {
	data, err := json.Marshal(struct {
		Name   string   `json:"name"`
		Action *Action  `json:"action"`
		Grants []string `json:"grants"`
	}{name, c.Actions[name], c.ActionGrants(name)})
	if err != nil {
		// Strings, lists, and maps of strings always marshal.
		panic(err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ReadActionLocks reads every file of the action's lock set.
func (c *Config) ReadActionLocks(root, name string) ([]*LockedFile, error) {
	return readLocks(root, c.Actions[name].Locks(root))
}

// ActionApproval returns the record "actions allow" stores for the action,
// from its locked files as read by ReadActionLocks.
func (c *Config) ActionApproval(name string, files []*LockedFile) policy.HookApproval {
	return newApproval(c.ActionHash(name), files)
}

// actionApproveHint is the command that approves a workspace's actions.
const actionApproveHint = "sudo pshield workspace actions allow"

var actionWords = approvalWords{
	notApproved:  "this action is not approved (it is new, or its definition or grants changed)",
	since:        "in pshield's store of approved copies",
	filesChanged: "the action's locked files are not the ones that were approved",
	hint:         actionApproveHint,
}

// CheckAction verifies an action against the workspace's approvals and its
// stored copy, and returns the directory the copy is in. The script in the
// project tree plays no part: ActionEdits reports how it differs. A
// *HookError says why the action may not run.
func (c *Config) CheckAction(configDir, root, name string, approvals []policy.HookApproval) (string, error) {
	tree := ""
	_, err := checkApproval(c.ActionHash(name), approvals, actionWords, func(approved *policy.HookApproval) ([]*LockedFile, error) {
		tree = ActionStorePath(configDir, root, name, approved)
		files, err := readLocks(tree, c.Actions[name].Locks(root))
		if err != nil {
			return nil, &HookError{Reason: fmt.Sprintf("the approved copy is missing or damaged: %v", err), Hint: "approve again with: " + actionApproveHint}
		}
		return files, nil
	})
	if err != nil {
		return "", err
	}
	return tree, nil
}

// ActionEdits returns the action's locked files whose copy in the project
// tree differs from the approved one, or cannot be read. A sandbox may edit
// them: the approved copy is what runs.
func (c *Config) ActionEdits(root, name string, approvals []policy.HookApproval) []string {
	hash := c.ActionHash(name)
	var edits []string
	for i := range approvals {
		if approvals[i].Rule != hash {
			continue
		}
		for _, rel := range c.Actions[name].Locks(root) {
			if f, err := ReadLockedFile(root, rel); err != nil || f.Sum() != approvals[i].Files[rel] {
				edits = append(edits, rel)
			}
		}
		break
	}
	return edits
}
