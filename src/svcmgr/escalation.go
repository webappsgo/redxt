package service

import (
	"fmt"
	"os"
	"os/exec"
	osuser "os/user"
	"strings"
)

// Method identifies one way of obtaining elevated privileges.
type Method string

// Escalation methods, named per AI.md PART 24 "Escalation Detection by OS".
const (
	MethodNone      Method = "none"
	MethodSudo      Method = "sudo"
	MethodSu        Method = "su"
	MethodPkexec    Method = "pkexec"
	MethodDoas      Method = "doas"
	MethodOsascript Method = "osascript"
	MethodRunas     Method = "runas"
	MethodUAC       Method = "uac"
)

// PathLookup resolves whether an external command is available on PATH.
type PathLookup interface {
	LookPath(name string) (string, error)
}

type escalationProber interface {
	PathLookup
	Run(name string, args ...string) error
}

type osPathLookup struct{}

// NewOSPathLookup returns the production PathLookup backed by exec.LookPath.
func NewOSPathLookup() PathLookup { return osPathLookup{} }

func (osPathLookup) LookPath(name string) (string, error) { return exec.LookPath(name) }

func (osPathLookup) Run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// DetectEscalationMethods returns only methods whose authorization can be
// established without prompting. su is deliberately excluded: it is only a
// last resort after the operator accepts an escalation prompt.
func DetectEscalationMethods(goos string, elevated bool, lookup PathLookup) ([]Method, error) {
	if elevated {
		return []Method{MethodNone}, nil
	}
	p, ok := lookup.(escalationProber)
	if !ok {
		return nil, fmt.Errorf("service: escalation lookup cannot verify authorization")
	}
	groups := currentGroupNames()
	var methods []Method
	switch goos {
	case "linux":
		if canSudo(p, groups) {
			methods = append(methods, MethodSudo)
		}
		if canDoas(p) {
			methods = append(methods, MethodDoas)
		}
		if available(p, "pkexec") && graphicalSession() {
			methods = append(methods, MethodPkexec)
		}
	case "darwin":
		if canSudo(p, groups) {
			methods = append(methods, MethodSudo)
		}
		if available(p, "osascript") && graphicalSession() {
			methods = append(methods, MethodOsascript)
		}
	case "freebsd", "openbsd", "netbsd":
		if canDoas(p) {
			methods = append(methods, MethodDoas)
		}
		if canSudo(p, groups) {
			methods = append(methods, MethodSudo)
		}
	case "windows":
		return detectedWindowsMethods(windowsAdminMember(), windowsInteractiveSession()), nil
	default:
		return nil, fmt.Errorf("service: unsupported GOOS %q for escalation detection", goos)
	}
	return methods, nil
}

func detectedWindowsMethods(adminMember, interactive bool) []Method {
	if !adminMember || !interactive {
		return nil
	}
	return []Method{MethodUAC, MethodRunas}
}

func available(lookup PathLookup, name string) bool {
	_, err := lookup.LookPath(name)
	return err == nil
}

func canSudo(p escalationProber, groups map[string]bool) bool {
	if available(p, "sudo") && p.Run("sudo", "-n", "true") == nil {
		return true
	}
	if !groups["sudo"] && !groups["wheel"] && !groups["admin"] {
		return false
	}
	return available(p, "sudo")
}

func canDoas(p escalationProber) bool {
	if !available(p, "doas") {
		return false
	}
	return p.Run("doas", "-n", "true") == nil || p.Run("doas", "-C", "/etc/doas.conf", "true") == nil
}

func currentGroupNames() map[string]bool {
	result := make(map[string]bool)
	current, err := osuser.Current()
	if err != nil {
		return result
	}
	groups, err := current.GroupIds()
	if err != nil {
		return result
	}
	for _, gid := range groups {
		group, lookupErr := osuser.LookupGroupId(gid)
		if lookupErr == nil {
			result[group.Name] = true
		}
	}
	return result
}

func graphicalSession() bool {
	return strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
}

// DetectEscalation returns the first authorized method, or an error when no
// detected escalation path exists. It never treats su as authorization.
func DetectEscalation(goos string, elevated bool, lookup PathLookup) (Method, error) {
	methods, err := DetectEscalationMethods(goos, elevated, lookup)
	if err != nil {
		return "", err
	}
	if len(methods) == 0 {
		return "", fmt.Errorf("service: no detected privilege escalation method is available")
	}
	return methods[0], nil
}

// EscalationCommand returns the command line that re-invokes binaryPath
// with args under the given escalation method. It never runs the command.
func EscalationCommand(method Method, binaryPath string, args []string) ([]string, error) {
	switch method {
	case MethodNone:
		return append([]string{binaryPath}, args...), nil
	case MethodSudo:
		return append([]string{"sudo", binaryPath}, args...), nil
	case MethodSu:
		return []string{"su", "-c", shellJoin(append([]string{binaryPath}, args...))}, nil
	case MethodPkexec:
		return append([]string{"pkexec", binaryPath}, args...), nil
	case MethodDoas:
		return append([]string{"doas", binaryPath}, args...), nil
	case MethodOsascript:
		script := fmt.Sprintf("do shell script %q with administrator privileges", shellJoin(append([]string{binaryPath}, args...)))
		return []string{"osascript", "-e", script}, nil
	case MethodRunas:
		return append([]string{"__redxt_windows_escalation__", string(method), binaryPath}, args...), nil
	case MethodUAC:
		return append([]string{"__redxt_windows_escalation__", string(method), binaryPath}, args...), nil
	default:
		return nil, fmt.Errorf("service: unsupported escalation method %q", method)
	}
}

func shellJoin(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = shellQuote(arg)
	}
	return strings.Join(quoted, " ")
}

func shellQuote(arg string) string {
	return "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
}
