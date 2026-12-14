package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const maxAuthorizedCIDRsBody = 64 << 10

func (s *Server) taskAuthorizedCIDRs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cidrs, err := s.m.PG().ListTaskAuthorizedCIDRs(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]string, 0, len(cidrs))
	for _, network := range cidrs {
		out = append(out, network.String())
	}
	change, err := s.m.PG().LatestTaskPolicyChange(taskID, "authorized_cidrs")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cidrs": out, "last_change": change})
}

func (s *Server) setTaskAuthorizedCIDRs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthorizedCIDRsBody)
	cidrs, operator, reason, err := decodeAuthorizedCIDRs(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if strings.TrimSpace(reason) == "" {
		writeErr(w, http.StatusBadRequest, "变更预授权范围必须填写 reason")
		return
	}
	operator = auditOperator(r, operator)
	// The envelope change may lift or restore read-only mode. Update the live
	// task and its guard through the manager, which serializes this write with
	// program-profile edits and applies both derived fields from the committed
	// row under the same lock.
	if _, err := s.m.UpdateTaskAuthorizedCIDRs(t.ID, cidrs, operator, reason); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	networks, err := s.m.PG().ListTaskAuthorizedCIDRs(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]string, 0, len(networks))
	for _, network := range networks {
		out = append(out, network.String())
	}
	change, err := s.m.PG().LatestTaskPolicyChange(taskID, "authorized_cidrs")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cidrs": out, "last_change": change})
}

func decodeAuthorizedCIDRs(body io.Reader) ([]string, string, string, error) {
	invalid := errors.New("请求正文必须包含一个 cidrs 字符串数组；清空范围请传 []")
	decoder := json.NewDecoder(body)
	expect := func(want json.Token) error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if token != want {
			return invalid
		}
		return nil
	}
	if err := expect(json.Delim('{')); err != nil {
		return nil, "", "", err
	}
	if err := expect("cidrs"); err != nil {
		return nil, "", "", err
	}
	var cidrs []string
	if err := decoder.Decode(&cidrs); err != nil {
		return nil, "", "", err
	}
	if cidrs == nil {
		return nil, "", "", invalid
	}
	var operator, reason string
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil, "", "", invalid
		}
		if err != nil {
			return nil, "", "", err
		}
		if token == json.Delim('}') {
			break
		}
		key, ok := token.(string)
		if !ok {
			return nil, "", "", invalid
		}
		switch key {
		case "operator":
			if err := decoder.Decode(&operator); err != nil {
				return nil, "", "", err
			}
		case "reason":
			if err := decoder.Decode(&reason); err != nil {
				return nil, "", "", err
			}
		default:
			return nil, "", "", invalid
		}
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err != nil {
			return nil, "", "", err
		}
		return nil, "", "", invalid
	}
	for _, cidr := range cidrs {
		if strings.TrimSpace(cidr) == "" {
			return nil, "", "", errors.New("cidrs 不能包含空值")
		}
	}
	return cidrs, strings.TrimSpace(operator), strings.TrimSpace(reason), nil
}
