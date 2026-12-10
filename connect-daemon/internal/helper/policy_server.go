package helper

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"slices"
)

// policyRecordName is the record of the interfaces sessions the policy
// granted have open. Their names are in no approval, so a helper that
// starts after a crash reads them from here to remove what was left.
const policyRecordName = "policy-interfaces.json"

// policyRecord is the record's contents.
type policyRecord struct {
	Interfaces []string `json:"interfaces"`
}

// loadPolicyRecord returns the interface names the record holds, whether
// there is a record, and whether it could be read. A record that cannot be
// read is logged and names nothing, and a name the policy never grants is
// logged and skipped: nothing outside the policy's naming is ever removed on
// the record's say.
func (s *Server) loadPolicyRecord() (names []string, exists, readable bool) {
	data, err := s.Backend.LoadRecord(policyRecordName)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, true
	case err != nil:
		s.log().Error("read policy interface record", "err", err)
		return nil, true, false
	}
	var record policyRecord
	if err := decodeStrict(data, &record); err != nil {
		s.log().Error("policy interface record refused", "err", err)
		return nil, true, false
	}
	for _, name := range record.Interfaces {
		if !policyInterface.MatchString(name) {
			s.log().Error("policy interface record names an interface the policy never grants", "interface", clip(name))
			continue
		}
		names = append(names, name)
	}
	return names, true, true
}

// recordPolicyInterface adds the interface to the record, or removes it,
// and writes the record. On a failure to write, the set in memory keeps the
// change, so the next write carries it.
func (s *Server) recordPolicyInterface(name string, add bool) error {
	s.recordMu.Lock()
	defer s.recordMu.Unlock()
	s.mu.Lock()
	if s.granted == nil {
		s.granted = make(map[string]bool)
	}
	if add {
		s.granted[name] = true
	} else {
		delete(s.granted, name)
	}
	names := slices.Sorted(maps.Keys(s.granted))
	s.mu.Unlock()
	if len(names) == 0 {
		return s.Backend.DeleteRecord(policyRecordName)
	}
	data, err := json.Marshal(policyRecord{Interfaces: names})
	if err != nil {
		return err
	}
	return s.Backend.SaveRecord(policyRecordName, data)
}
