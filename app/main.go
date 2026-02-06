package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// Usage: your_program.sh <command> <arg1> <arg2> ...
func main() {
	// You can use print statements as follows for debugging, they'll be visible when running tests.
	fmt.Fprintf(os.Stderr, "Logs from your program will appear here!\n")

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: mygit <command> [<args>...]\n")
		os.Exit(1)
	}

	switch command := os.Args[1]; command {
	case "init":
		for _, dir := range []string{".git", ".git/objects", ".git/refs"} {
			if err := os.MkdirAll(dir, 0755); err != nil {
				fmt.Fprintf(os.Stderr, "Error creating directory: %s\n", err)
			}
		}

		headFileContents := []byte("ref: refs/heads/main\n")
		if err := os.WriteFile(".git/HEAD", headFileContents, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing file: %s\n", err)
		}

		fmt.Println("Initialized git directory")
	case "cat-file":
		if len(os.Args) < 4 {
			fmt.Fprintf(os.Stderr, "require the hash of the file to read")
			os.Exit(1)
		}

		hash := os.Args[3]
		filePath := fmt.Sprintf(".git/objects/%s/%s", hash[0:2], hash[2:])
		file, err := os.Open(filePath)
		defer file.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error while reading the hash file")
			os.Exit(1)
		}

		zlibReader, err := zlib.NewReader(file)
		if err != nil {
			log.Fatalf("failed to create zlib reader: %v", err)
		}
		defer zlibReader.Close()

		scanner := bufio.NewScanner(zlibReader)

		onNull := func(data []byte, atEOF bool) (advance int, token []byte, err error) {
			if i := bytes.IndexByte(data, 0); i >= 0 {
				return i + 1, data[0:i], nil
			}
			if atEOF {
				if len(data) > 0 {
					return len(data), data, nil
				}
				return 0, nil, nil
			}
			return 0, nil, nil
		}

		scanner.Split(onNull)

		if scanner.Scan() {
			beforeNull := scanner.Bytes()
			if len(beforeNull) <= 5 {
				fmt.Fprintf(os.Stderr, "Invalid data in blob object")
				os.Exit(1)
			}
			//length to ignore as of now
			_ = beforeNull[5:]
		}

		if scanner.Scan() {
			fmt.Print(scanner.Text())
		}
	case "hash-object":
		if len(os.Args) < 3 {
			fmt.Fprintf(os.Stderr, "require the hash of the file to read")
			os.Exit(1)
		}
		writeFlag := false
		var fileName string
		if os.Args[2] == "-w" {
			writeFlag = true
			fileName = os.Args[3]
		} else {
			fileName = os.Args[2]
		}
		file, err := os.Open(fileName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hast-object: Error while reading the file")
			os.Exit(1)
		}
		defer file.Close()

		buffer := make([]byte, 1024)
		var sb strings.Builder
		for {
			n, err := file.Read(buffer)
			if err == io.EOF {
				break // End of file reached
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "hast-object: Error while reading the file")
				os.Exit(1)
			}
			sb.WriteString(string(buffer[:n]))
		}
		data := sb.String()
		length := len(data)

		stringToSHA := fmt.Sprintf("blob %d\x00%s", length, data)

		hasher := sha1.New()
		hasher.Write([]byte(stringToSHA))
		result := fmt.Sprintf("%x", hasher.Sum(nil))
		fmt.Printf(result)

		if writeFlag {
			//write to zlib file
			dirPath := fmt.Sprintf(".git/objects/%s/", result[0:2])
			if err := os.MkdirAll(dirPath, os.ModeDir); err == nil {
				file, err := os.Create(filepath.Join(dirPath, result[2:]))
				if err != nil {
					fmt.Fprint(os.Stderr, "Error writing to object")
					os.Exit(1)
				}
				defer file.Close()

				zlibWriter := zlib.NewWriter(file)
				defer zlibWriter.Close()
				zlibWriter.Write([]byte(stringToSHA))
			}
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown command %s\n", command)
		os.Exit(1)
	}
}
