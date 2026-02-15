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
	"sort"
	"strings"
)

type TREE struct {
	Mode string
	Type string
	Sha  []byte
	Name string
}

func readDir(dirPath string) []byte {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		log.Fatal(err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	// fmt.Printf("Listing contents of %s:\n", dirPath)
	var createdTree strings.Builder
	var sha []byte
	var byteData []byte
	for _, entry := range entries {
		if entry.Name()[0] == '.' {
			continue
		}

		// fmt.Printf(" [Processed entry ] %s\n", entry.Name())
		if entry.IsDir() {
			sha = readDir(filepath.Join(dirPath, entry.Name()))
			byteData = []byte(fmt.Sprintf("40000 %s", entry.Name()))
		} else {
			// fmt.Printf(" [FILE] %s\n", entry.Name())
			sha = convertToSHAAndWrite("blob", readDataFromFile(filepath.Join(dirPath, entry.Name())), true)
			byteData = []byte(fmt.Sprintf("100644 %s", entry.Name()))

		}
		createdTree.Write(byteData)
		createdTree.WriteByte('\x00')
		createdTree.Write(sha)

	}
	return convertToSHAAndWrite("tree", &createdTree, true)
}

func readDataFromFile(fileName string) *strings.Builder {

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

	return &sb
}

func convertToSHAAndWrite(datatype string, sb *strings.Builder, createObj bool) []byte {
	data := sb.String()
	length := len(data)

	stringToSHA := fmt.Sprintf("%s %d\x00%s", datatype, length, data)

	hasher := sha1.New()
	hasher.Write([]byte(stringToSHA))
	computedSHA := hasher.Sum(nil)
	result := fmt.Sprintf("%x", computedSHA)

	//write to zlib file
	if createObj {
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
	return computedSHA
}

func onNull(data []byte, atEOF bool) (advance int, token []byte, err error) {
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
		readedData := readDataFromFile(fileName)
		shaBytes := convertToSHAAndWrite("blob", readedData, writeFlag)
		fmt.Printf("%x", shaBytes)

	case "ls-tree":
		if len(os.Args) < 3 {
			fmt.Fprintf(os.Stderr, "require the hash of the file to read")
			os.Exit(1)
		}
		printNameOnly := false
		var treeSHA string
		if os.Args[2] == "--name-only" {
			printNameOnly = true
			treeSHA = os.Args[3]
		} else {
			treeSHA = os.Args[2]
		}

		filePath := fmt.Sprintf(".git/objects/%s/%s", treeSHA[0:2], treeSHA[2:])
		file, err := os.Open(filePath)

		if err != nil {
			fmt.Fprint(os.Stderr, "Error reading the tree object")
			os.Exit(1)
		}
		defer file.Close()

		zlibReader, err := zlib.NewReader(file)
		if err != nil {
			fmt.Fprint(os.Stderr, "Error reading the compressed tree object")
			os.Exit(1)
		}
		defer zlibReader.Close()

		bytesRead, err := io.ReadAll(zlibReader)

		if err != nil {
			fmt.Fprint(os.Stderr, "Error reading the compressed tree object")
			os.Exit(1)
		}

		var trees []TREE

		headerEndIdx := bytes.IndexByte(bytesRead, 0)
		if headerEndIdx == -1 {
			fmt.Fprint(os.Stderr, "Invalid formatting")
			os.Exit(1)
		}
		//header data(ignoring for now)
		_ = bytesRead[0:headerEndIdx]

		body := bytesRead[headerEndIdx+1:]

		for {
			//each line has "<mode> <name>\0<20 byte sha>
			spaceIdx := bytes.IndexByte(body, ' ')
			nullIdx := bytes.IndexByte(body, 0)

			if spaceIdx == -1 {
				break
			}
			if nullIdx == -1 {
				break
			}

			mode := body[0:spaceIdx]
			name := body[spaceIdx+1 : nullIdx]
			sha := body[nullIdx+1 : nullIdx+21]
			body = body[nullIdx+21:]
			tree := TREE{
				Mode: string(mode),
				Name: string(name),
				Sha:  sha,
			}
			trees = append(trees, tree)
		}

		for _, tree := range trees {
			if printNameOnly {
				fmt.Println(tree.Name)
			}
		}

	case "write-tree":
		dirPath := "."
		outputSHA := readDir(dirPath)
		fmt.Printf("%x", outputSHA)

	case "commit-tree":
		treeSHA := os.Args[2]
		var parentSHA string
		var message string
		if os.Args[3] == "-p" {
			parentSHA = os.Args[4]
			message = os.Args[6]
		} else {
			message = os.Args[4]
		}
		var commitContent strings.Builder

		commitContent.WriteString(fmt.Sprintf("tree %s", treeSHA))
		commitContent.WriteByte('\n')
		if os.Args[3] == "-p" {
			commitContent.WriteString(fmt.Sprintf("parent %s", parentSHA))
			commitContent.WriteByte('\n')
		}

		commitContent.WriteString("author Ananjay Gurjar <ananjaygurjar92@gmail.com> 1234567890 +0000")
		commitContent.WriteByte('\n')

		commitContent.WriteString("commiter Ananjay Gurjar <ananjaygurjar92@gmail.com> 1234567890 +0000")
		commitContent.WriteByte('\n')

		commitContent.WriteByte('\n')

		commitContent.WriteString(message)
		commitContent.WriteByte('\n')

		commitSHA := convertToSHAAndWrite("commit", &commitContent, true)
		fmt.Printf("%x", commitSHA)

	default:
		fmt.Fprintf(os.Stderr, "Unknown command %s\n", command)
		os.Exit(1)
	}
}
