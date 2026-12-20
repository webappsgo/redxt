package clioutput

import "io"

type errorPrefixWriter struct {
	writer io.Writer
}

// PrefixErrorOutput prefixes each diagnostic written through the returned
// writer with the CLI's required Error marker.
func PrefixErrorOutput(writer io.Writer) io.Writer {
	return errorPrefixWriter{writer: writer}
}

func (w errorPrefixWriter) Write(value []byte) (int, error) {
	if len(value) == 0 {
		return 0, nil
	}
	message := make([]byte, 0, len(value)+len("Error: "))
	message = append(message, "Error: "...)
	message = append(message, value...)
	n, err := w.writer.Write(message)
	if err != nil {
		return 0, err
	}
	if n != len(message) {
		return 0, io.ErrShortWrite
	}
	return len(value), nil
}
