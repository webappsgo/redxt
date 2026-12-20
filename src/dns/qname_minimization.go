package dns

import (
	"errors"
	"strings"

	mdns "github.com/miekg/dns"
)

var ErrInvalidMinimizationName = errors.New("dns: invalid QNAME minimization name")

// MinimizedQuestions returns the ancestor NS probes followed by the original
// question. It does not include the root NS probe because that is supplied by
// the root-hints priming process.
func MinimizedQuestions(name string, qtype, qclass uint16) ([]mdns.Question, error) {
	canonical, err := canonicalName(name)
	if err != nil || qtype == 0 || qclass != mdns.ClassINET {
		return nil, ErrInvalidMinimizationName
	}
	if canonical == "." {
		return []mdns.Question{{Name: canonical, Qtype: qtype, Qclass: qclass}}, nil
	}
	labels := strings.Split(strings.TrimSuffix(canonical, "."), ".")
	questions := make([]mdns.Question, 0, len(labels))
	for index := len(labels) - 1; index > 0; index-- {
		ancestor := strings.Join(labels[index:], ".") + "."
		questions = append(questions, mdns.Question{Name: ancestor, Qtype: mdns.TypeNS, Qclass: qclass})
	}
	questions = append(questions, mdns.Question{Name: canonical, Qtype: qtype, Qclass: qclass})
	return questions, nil
}
