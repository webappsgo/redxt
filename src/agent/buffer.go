package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type metricBuffer struct {
	path    string
	maximum int
	samples []AgentSample
}

func openMetricBuffer(dataDir string, maximum int) (*metricBuffer, error) {
	if maximum < 1 {
		return nil, fmt.Errorf("collection.buffer_size must be greater than zero")
	}
	dir := filepath.Join(dataDir, "agent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("agent buffer path is not a directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	buffer := &metricBuffer{path: filepath.Join(dir, "metrics-buffer.json"), maximum: maximum}
	info, err := os.Lstat(buffer.path)
	if errors.Is(err, os.ErrNotExist) {
		return buffer, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("agent metric buffer is not a regular file")
	}
	if err := os.Chmod(buffer.path, 0o600); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(buffer.path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &buffer.samples); err != nil {
		return nil, fmt.Errorf("decode agent metric buffer: %w", err)
	}
	if len(buffer.samples) > maximum {
		buffer.samples = append([]AgentSample(nil), buffer.samples[len(buffer.samples)-maximum:]...)
	}
	return buffer, nil
}

func (b *metricBuffer) add(sample AgentSample) error {
	b.samples = append(b.samples, sample)
	if len(b.samples) > b.maximum {
		b.samples = append([]AgentSample(nil), b.samples[len(b.samples)-b.maximum:]...)
	}
	return b.save()
}

func (b *metricBuffer) remove(count int) error {
	if count < 0 || count > len(b.samples) {
		return fmt.Errorf("invalid metric buffer removal count")
	}
	b.samples = append([]AgentSample(nil), b.samples[count:]...)
	return b.save()
}

func (b *metricBuffer) save() error {
	data, err := json.Marshal(b.samples)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(b.path), ".metrics-buffer-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return replaceBufferFile(tmpPath, b.path)
}
