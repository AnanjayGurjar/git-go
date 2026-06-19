package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type TREE struct {
	Mode string
	Type string
	Sha  []byte
	Name string
}

type UnresolvedDelta struct {
	BaseHash []byte
	Payload  []byte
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
			sha = convertToSHAAndWrite("blob", readDataFromFile(filepath.Join(dirPath, entry.Name())), true, "")
			byteData = []byte(fmt.Sprintf("100644 %s", entry.Name()))

		}
		createdTree.Write(byteData)
		createdTree.WriteByte('\x00')
		createdTree.Write(sha)

	}
	return convertToSHAAndWrite("tree", &createdTree, true, "")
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

func ReadPktLine(r io.Reader) ([]byte, error) {
	lenBytes := make([]byte, 4)
	_, err := io.ReadFull(r, lenBytes)
	if err != nil {
		return nil, err
	}

	hexaLength := string(lenBytes)
	if hexaLength == "0000" {
		//flush packet
		return nil, nil
	}
	length, err := strconv.ParseInt(hexaLength, 16, 32)
	if err != nil {
		return nil, fmt.Errorf("Invalid length for the data")
	}

	data := make([]byte, length-4)
	_, err = io.ReadFull(r, data)
	if err != nil {
		return nil, fmt.Errorf("Error while reading the data from pkt line %v", err)
	}
	return data, nil
}

func EncodeDataToPktLine(data string) []byte {
	dataLength := len(data) + 4
	//04x ensures the hex is always of 4 length, f will be converted to 000f, 55 to 0055 and 1000 to 1000
	hexStringLength := fmt.Sprintf("%04x", dataLength)
	return []byte(hexStringLength + data)
}

func readObjectHeader(r *bufio.Reader) (objType int, size int, err error) {
	firstByte, err := r.ReadByte()
	if err != nil {
		return 0, 0, fmt.Errorf("Error while reading first byte %v", err)
	}
	//For a byte say 1101 1110 , last 4 bits 1110 is size and 3 bits 101 represent type

	objType = (int)(firstByte>>4) & 7
	size = int(firstByte & 15)
	shift := 4

	// If the highest bit (MSB) is 1, it means "continue reading the next byte"
	for firstByte&0x80 != 0 {
		firstByte, err = r.ReadByte()
		if err != nil {
			return 0, 0, err
		}
		// Add the lower 7 bits of the current byte to our size
		size |= int(firstByte&0x7f) << shift
		shift += 7
	}
	return objType, size, nil
}

func convertToSHAAndWrite(datatype string, sb *strings.Builder, createObj bool, directory string) []byte {
	data := sb.String()
	length := len(data)

	stringToSHA := fmt.Sprintf("%s %d\x00%s", datatype, length, data)

	hasher := sha1.New()
	hasher.Write([]byte(stringToSHA))
	computedSHA := hasher.Sum(nil)
	result := fmt.Sprintf("%x", computedSHA)

	//write to zlib file
	if createObj {
		var dirPath string
		if directory != "" {
			dirPath = fmt.Sprintf("%s/.git/objects/%s/", directory, result[0:2])
		} else {
			dirPath = fmt.Sprintf(".git/objects/%s/", result[0:2])
		}

		if err := os.MkdirAll(dirPath, 0755); err == nil {
			file, err := os.Create(filepath.Join(dirPath, result[2:]))
			if err != nil {
				fmt.Fprint(os.Stderr, "Error writing to object ", err)
				os.Exit(1)
			}
			defer file.Close()

			zlibWriter := zlib.NewWriter(file)
			defer zlibWriter.Close()
			_, err = zlibWriter.Write([]byte(stringToSHA))
			if err != nil {
				fmt.Fprint(os.Stderr, "Error writing to from zlib ", err)
				os.Exit(1)
			}
		}
	}
	return computedSHA
}

func convertToSHAAndWriteBytes(datatype string, data []byte, createObj bool, directory string) []byte {
	var sb strings.Builder
	sb.Write(data)
	return convertToSHAAndWrite(datatype, &sb, createObj, directory)
}

func getObjectType(objType int) string {
	switch objType {
	case 1:
		return "commit"
	case 2:
		return "tree"
	case 3:
		return "blob"
	case 4:
		return "tag"
	default:
		return "unkonwn"
	}
}

func consumeREFDelta(baseHash []byte, payload []byte, directory string) error {
	baseObjSize, bytesRead := readDeltaSize(payload)
	payload = payload[bytesRead:]
	targetObjSize, bytesRead := readDeltaSize(payload)
	payload = payload[bytesRead:]

	i := 0
	baseObjBytes, objType, err := readObject(hex.EncodeToString(baseHash), directory)
	
	if err != nil {
		return err
	}

	if len(baseObjBytes) != baseObjSize {
		panic(fmt.Sprintf(
			"CORRUPT BASE OBJECT: Git patch expects a %d-byte base object, but the file on disk is %d bytes.\nHash: %x", 
			baseObjSize, len(baseObjBytes), baseHash,
		))
	}
	dataBuffer := bytes.NewBuffer(make([]byte, 0, targetObjSize))
	for i < len(payload) {
		cmd := payload[i]
		i++
		msb := cmd & 0x80
		if msb == 0 {
			// add
			size := int(cmd)
			dataBuffer.Write(payload[i : i+size])
			i = i + size

		} else {
			// copy
			finalOffset := 0
			for j := 0; j < 4; j++ {
				if (cmd & (1 << j)) != 0 {
					finalOffset |= int(payload[i]) << (8 * j)
					i++
				}
			}

			finalSize := 0
			for j := 0; j < 3; j++ {
				if (cmd & (1 << (j + 4))) != 0 {
					finalSize |= int(payload[i]) << (8 * j)
					i++
				}
			}
			//if size is 0, means it is 65,536 bytes
			if finalSize == 0 {
				finalSize = 0x10000
			}

			dataBuffer.Write(baseObjBytes[finalOffset : finalOffset+finalSize])

		}
	}

	convertToSHAAndWriteBytes(objType, dataBuffer.Bytes(), true, directory)
	return nil
}

func readObject(hash string, directoryPath string) ([]byte, string, error) {
	var filePath string
	if directoryPath != "" {
		filePath = filepath.Join(directoryPath, ".git", "objects", hash[0:2], hash[2:])
	} else {
		filePath = filepath.Join(".git", "objects", hash[0:2], hash[2:])
	}

	file, err := os.Open(filePath)
	defer file.Close()
	if err != nil {
		return nil, "", fmt.Errorf("Error while reading the hash file failed here..... %v", err)
	}

	zlibReader, err := zlib.NewReader(file)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create zlib reader: %v", err)
	}
	defer zlibReader.Close()

	data, err := io.ReadAll(zlibReader)
	if err != nil {
		return nil, "", err
	}

	// Find the null byte \x00 that separates the header from the payload
	nullIdx := bytes.IndexByte(data, 0)
	if nullIdx == -1 {
		return nil, "", fmt.Errorf("invalid object format: missing null byte")
	}

	// Parse the header (e.g., "blob 145")
	header := string(data[:nullIdx])
	objType := strings.Split(header, " ")[0]

	payload := data[nullIdx+1:]

	return payload, objType, nil
}

func readDeltaSize(payload []byte) (int, int) {
	size := 0
	bytesRead := 0
	shift := 0
	for i := 0; i < len(payload); i++ {
		bytesRead++
		size |= (int(payload[i]&0x7f) << shift)
		msb := int(payload[i] & 0x80)
		if msb == 0 {
			break
		}
		shift += 7
	}

	return size, bytesRead
}

func getRootTreeHash(commitHash string, directory string) (string, error) {
	payload, objType, err := readObject(commitHash, directory)

	if err != nil {
		return "", err
	}
	if objType != "commit" {
		return "", fmt.Errorf("expected commit, got %s", objType)
	}

	//get the root tree hash
	lines := strings.Split(string(payload), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "tree ") {
			return strings.TrimPrefix(line, "tree "), nil
		}
	}
	return "", fmt.Errorf("could not find tree hash in commit")
}

func checkoutTree(treeHash string, currentPath string, gitDirPath string) error {
	payload, objType, err := readObject(treeHash, gitDirPath) // Always look in the root!
	if err != nil {
		return err
	}
	if objType != "tree" {
		return fmt.Errorf("expected tree, got %s", objType)
	}

	if err := os.MkdirAll(currentPath, 0755); err != nil {
		fmt.Println("error while making the direcotry ", err)
		os.Exit(1)
	}

	offset := 0
	for offset < len(payload) {
		spaceIdx := bytes.IndexByte(payload[offset:], ' ')
		if spaceIdx == -1 {
			break
		}
		mode := string(payload[offset : offset+spaceIdx])
		offset += spaceIdx + 1

		nullIdx := bytes.IndexByte(payload[offset:], 0)
		if nullIdx == -1 {
			break
		}
		name := string(payload[offset : offset+nullIdx])
		offset += nullIdx + 1

		binaryHash := payload[offset : offset+20]
		entryHash := hex.EncodeToString(binaryHash)
		offset += 20

		entryPath := filepath.Join(currentPath, name)

		if mode == "40000" || mode == "040000" {
			err = checkoutTree(entryHash, entryPath, gitDirPath)
			if err != nil {
				return err
			}
		} else {
			err = checkoutBlob(entryHash, entryPath, gitDirPath, mode)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

var clonedirectory string

func checkoutBlob(blobHash string, path string, gitDirPath string, mode string) error {
	payload, objType, err := readObject(blobHash, gitDirPath)
	if err != nil {
		return err
	}
	if objType != "blob" {
		return fmt.Errorf("expected blob, got %s", objType)
	}

	var perm os.FileMode = 0644
	if mode == "100755" {
		perm = 0755 
	}

	// Write to the current working path
	return os.WriteFile(path, payload, perm)
}
// func onNull(data []byte, atEOF bool) (advance int, token []byte, err error) {
// 	if i := bytes.IndexByte(data, 0); i >= 0 {
// 		return i + 1, data[0:i], nil
// 	}
// 	if atEOF {
// 		if len(data) > 0 {
// 			return len(data), data, nil
// 		}
// 		return 0, nil, nil
// 	}
// 	return 0, nil, nil
// }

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
		data, _, err := readObject(hash, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error while reading the hash ", err)
			os.Exit(1)
		}
		fmt.Print(string(data))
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
		shaBytes := convertToSHAAndWrite("blob", readedData, writeFlag, "")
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

		commitSHA := convertToSHAAndWrite("commit", &commitContent, true, "")
		fmt.Printf("%x", commitSHA)

	case "clone":
		repoUrl := os.Args[2]
		targetDirectory := os.Args[3]

		absPath, err := filepath.Abs(targetDirectory)
		targetDirectory = absPath


		for _, dir := range []string{".git", ".git/objects", ".git/refs"} {
			fullPath := filepath.Join(targetDirectory, dir)
			if err := os.MkdirAll(fullPath, 0755); err != nil {
				fmt.Fprintf(os.Stderr, "Error creating directory: %s\n", err)
			}
		}

		// Note: The remote server logs indicated it uses 'master', not 'main'
		headFileContents := []byte("ref: refs/heads/master\n")
		headPath := filepath.Join(targetDirectory, ".git", "HEAD")
		if err := os.WriteFile(headPath, headFileContents, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing HEAD file: %s\n", err)
		}

		//refrence discovery
		discoverUrl := repoUrl + ".git/info/refs?service=git-upload-pack"

		req, err := http.NewRequest("GET", discoverUrl, nil)
		if err != nil {
			fmt.Printf("Error getting refrence %s", err.Error())
			os.Exit(1)
		}
		req.Header.Set("User-Agent", "git/2.32.0")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Git-Protocol", "version=1")
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}

		contentType := response.Header.Get("Content-Type")
		if contentType != "application/x-git-upload-pack-advertisement" {
			fmt.Printf("Warning: Unexpected Content-Type from server: %s\n", contentType)
		}
		defer response.Body.Close()
		var headCommitHash string
		for {
			data, err := ReadPktLine(response.Body)
			if err == io.EOF {
				break
			}

			if err != nil {
				fmt.Printf("Error while reading the packet file %v", err)
				os.Exit(1)
			}

			line := string(data)
			if strings.Contains(line, "HEAD") {
				splitData := strings.Split(line, " ")
				headCommitHash = splitData[0]

				if nullIdx := strings.Index(headCommitHash, "\x00"); nullIdx != -1 {
					headCommitHash = headCommitHash[nullIdx+1:]
				}

				fmt.Printf("HEAD commit found %s\n", headCommitHash)
				break
			}

		}

		if headCommitHash == "" {
			fmt.Printf("Empty head commit, can't proceed")
			os.Exit(1)
		}

		//Packfile Negotiation & Demultiplexing

		var reqBody bytes.Buffer

		uploadPackURL := repoUrl + "/git-upload-pack"
		reqBody.Write(EncodeDataToPktLine(fmt.Sprintf("want %s side-band-64k\n", headCommitHash)))
		reqBody.Write([]byte("0000"))
		reqBody.Write(EncodeDataToPktLine("done\n"))

		req, err = http.NewRequest("POST", uploadPackURL, &reqBody)
		if err != nil {
			panic(err)
		}
		req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		req.Header.Set("Accept", "application/x-git-upload-pack-result")

		postResponse, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}
		defer postResponse.Body.Close()
		var packFile *os.File
		packDir := filepath.Join(targetDirectory, ".git", "objects", "pack")
		if err := os.MkdirAll(packDir, 0755); err != nil {
			panic(err)
		}

		packFilePath := filepath.Join(packDir, "downloaded.pack")
		packFile, err = os.Create(packFilePath)
		for {
			data, err := ReadPktLine(postResponse.Body)
			if err == io.EOF {
				break
			}
			if err != nil {
				panic(err)
			}
			if data == nil {
				continue // flush packet
			}

			// The server often sends a "NAK" to acknowledge the negotiation before the packfile
			if strings.HasPrefix(string(data), "NAK") {
				continue
			}

			channel := data[0]
			payload := data[1:]

			if err != nil {
				fmt.Printf("Error while creating packfile\n")
				panic(err)
			}

			switch channel {
			case 1:
				_, err := packFile.Write(payload)

				if err != nil {
					fmt.Printf("Error while writing to data to packfile\n")
					panic(err)
				}
			case 2:
				//progress message
				fmt.Println(string(payload))
			case 3:
				//error
				fmt.Printf("error while getting the packfile payload %v\n", string(payload))
				os.Exit(1)
			}
		}
		packFile.Sync()

		packFile, err = os.Open(targetDirectory + "/.git/objects/pack/downloaded.pack")
		if err != nil {
			fmt.Printf("ERror opening the pack file")
			panic(err)
		}
		header := make([]byte, 12)
		_, err = io.ReadFull(packFile, header)
		if err != nil {
			fmt.Printf("Error while reading header here %v", err)
			panic(err)
		}
		objCount := int(header[8])<<24 | int(header[9])<<16 | int(header[10])<<8 | int(header[11])
		fmt.Printf("object count %d\n", objCount)
		packfileReader := bufio.NewReader(packFile)

		var unresolvedDeltas []UnresolvedDelta
		// fmt.Println("object count ", objCount)
		for i := 0; i < objCount; i++ {
			objType, size, err := readObjectHeader(packfileReader)
			if err != nil {
				fmt.Println("invalid hearder ... ", err)
				os.Exit(1)
			}
			// fmt.Printf("object of type %d with size %d\n", objType, size)
			//for ref delta
			var baseHash []byte
			if objType == 7 {
				baseHash = make([]byte, 20)
				_, err := io.ReadFull(packfileReader, baseHash)
				if err != nil {
					panic(err)
				}
				// fmt.Printf("Is REF_DELTA. Base hash is %x\n", baseHash)
			}
			payload := make([]byte, size)
			zlibReader, err := zlib.NewReader(packfileReader)
			if err != nil {
				fmt.Println(packfileReader)
				fmt.Printf("Failed to create zlib reader %v\n", err)
				panic(err)
			}
			_, err = io.ReadFull(zlibReader, payload)
			if err != nil {
				panic(err)
			}

			_, err = io.Copy(io.Discard, zlibReader)
			if err != nil {
				panic(fmt.Errorf("zlib checksum validation failed: %v", err))
			}

			defer zlibReader.Close()
			if objType == 7 {
				unresolvedDeltas = append(unresolvedDeltas, UnresolvedDelta{
					BaseHash: baseHash,
					Payload:  payload,
				})

				
			} else {
				convertToSHAAndWriteBytes(getObjectType(objType), payload, true, targetDirectory)
			}

		}

		fmt.Printf("Resolving %d ref_deltas\n", len(unresolvedDeltas))
		
		for len(unresolvedDeltas) > 0 {
			var skippedDeltas []UnresolvedDelta
			resolvedCount := 0

			for _, delta := range unresolvedDeltas {
				err := consumeREFDelta(delta.BaseHash, delta.Payload, targetDirectory)
				
				if err != nil {
					// The base object doesn't exist yet! It might be another delta. Put it back in the queue to try again on the next pass.
					skippedDeltas = append(skippedDeltas, delta)
				} else {
					resolvedCount++
				}
			}

			// If we looped through the queue but couldn't resolve a single file, 
			// the packfile is broken (missing a base file completely).
			if resolvedCount == 0 {
				panic(fmt.Sprintf("Infinite delta loop! Missing base objects for %d deltas.", len(skippedDeltas)))
			}

			// Update the queue with only the ones that failed, and run the loop again
			unresolvedDeltas = skippedDeltas
		}

		treeForHeadHash, err := getRootTreeHash(headCommitHash, targetDirectory)
		if err != nil {
			fmt.Printf("Error while getting tree for HEAD %v", err)
			panic(err)
		}
		fmt.Println("tree for root ", treeForHeadHash)

		err = checkoutTree(treeForHeadHash, targetDirectory, targetDirectory)
		if err != nil {
			fmt.Printf("Error while checking out to HEAD %v", err)
			panic(err)
		}

		fmt.Println("Cloned Successfully at ", targetDirectory)

	default:
		fmt.Fprintf(os.Stderr, "Unknown command %s\n", command)
		os.Exit(1)
	}
}
