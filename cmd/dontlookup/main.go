package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	writeDir      = "output"
	logsDir       = "logs"
	plotsDir      = "plots"
	bbHeaderLen   = 10
	mpegFrameSize = 188
)

var parserDescriptions = map[string]string{
	"dvbs2-ip":                  "DVBS2 -> IP",
	"dvbs2-rev-ip":              "DVBS2 -> Reverse -> IP",
	"dvbs2-mpegts":              "DVBS2 -> MPEG-TS",
	"dvbs2-mpegts-crc":          "DVBS2 -> MPEG-TS with Generic CRC",
	"dvbs2-mpegts-newtec":       "DVBS2 -> MPEG-TS with Newtec CRC",
	"dvbs2-gse-stdlen-split-ip": "DVBS2 -> GSE (standard length, split frag ID) -> IP",
	"dvbs2-gse-stdlen-std-ip":   "DVBS2 -> GSE (standard length, standard frag ID) -> IP",
	"dvbs2-gse-len2-split-ip":   "DVBS2 -> GSE (hdrlen-2, split frag ID) -> IP",
	"dvbs2-gse-len2-std-ip":     "DVBS2 -> GSE (hdrlen-2, standard frag ID) -> IP",
}

var parserOrder = []string{
	"dvbs2-ip",
	"dvbs2-rev-ip",
	"dvbs2-mpegts",
	"dvbs2-mpegts-crc",
	"dvbs2-mpegts-newtec",
	"dvbs2-gse-stdlen-split-ip",
	"dvbs2-gse-stdlen-std-ip",
	"dvbs2-gse-len2-split-ip",
	"dvbs2-gse-len2-std-ip",
}

type parserList []string

func (p *parserList) String() string { return strings.Join(*p, ",") }

type runner struct {
	capturePath string
	readName    string
	data        []byte
	results     map[string]map[string]int
}

type dvbs2Result struct {
	protocolFile       string
	data               []byte
	bbframes           int
	crcEncodedBBFrames int
	zeroSkips          int
	bytesSearched      int
	bytesSkipped       int
}

type ipResult struct {
	protocolFile  string
	pcapFile      string
	data          []byte
	packets       int
	bytesSearched int
	bytesSkipped  int
}

type gseResult struct {
	protocolFile   string
	cacheFile      string
	data           []byte
	packets        int
	whole          int
	start          int
	middle         int
	end            int
	padding        int
	reassembled    int
	bytesSearched  int
	bytesSkipped   int
	protocolCounts map[uint16]int
}

type gseProcessor struct {
	result               gseResult
	out                  *os.File
	skips                *os.File
	cacheOut             *os.File
	cache                *fragmentCache
	hdrLenIncludesHeader bool
	split                bool
}

type mpegtsResult struct {
	protocolFile  string
	data          []byte
	packets       int
	headers       int
	bytesSearched int
	bytesSkipped  int
}

type crcResult struct {
	protocolFile  string
	data          []byte
	packets       int
	bytesSearched int
	bytesSkipped  int
}

type bbFrame struct {
	start        int
	end          int
	uplBytes     int
	syncDistance int
	payload      []byte
	crcEncoded   bool
}

type gsePacket struct {
	se           int
	lti          int
	length       int
	payload      []byte
	consumed     int
	fragID       int
	totalLength  int
	protocolType uint16
	data         []byte
	crc          []byte
	padding      bool
}

type fragmentCache struct {
	frags          map[int][]byte
	lengths        map[int]int
	numFragments   int
	numCollisions  int
	numReassembled int
	numStart       int
}

func newFragmentCache() *fragmentCache {
	return &fragmentCache{frags: map[int][]byte{}, lengths: map[int]int{}}
}

func (f *fragmentCache) update(pkt gsePacket) []byte {
	if pkt.padding || pkt.se == 3 {
		return nil
	}
	f.numFragments++
	payload := append([]byte(nil), pkt.data...)
	switch pkt.se {
	case 2:
		if _, ok := f.frags[pkt.fragID]; ok {
			f.numCollisions++
		} else {
			f.numStart++
		}
		f.frags[pkt.fragID] = payload
		f.lengths[pkt.fragID] = pkt.totalLength
	case 0:
		if cur, ok := f.frags[pkt.fragID]; ok {
			f.frags[pkt.fragID] = append(cur, payload...)
		}
	case 1:
		if cur, ok := f.frags[pkt.fragID]; ok {
			reassembled := append(cur, payload...)
			total := f.lengths[pkt.fragID]
			delete(f.frags, pkt.fragID)
			delete(f.lengths, pkt.fragID)
			if total >= len(reassembled) {
				f.numReassembled++
				return reassembled
			}
		}
	}
	return nil
}

func main() {
	capturePath, parsers, err := parseArgs(os.Args[1:])
	if err != nil {
		if err == errHelp {
			printUsage(os.Stdout)
			return
		}
		fmt.Fprintln(os.Stderr, err)
		printUsage(os.Stderr)
		os.Exit(2)
	}

	data, err := os.ReadFile(capturePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Capture file %q not found\n", capturePath)
		os.Exit(1)
	}
	if len(parsers) == 0 {
		parsers = []string{"all"}
	}
	toRun, err := expandParsers(parsers)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := ensureDirs(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	r := &runner{
		capturePath: capturePath,
		readName:    filepath.Base(capturePath),
		data:        data,
		results:     map[string]map[string]int{},
	}
	fmt.Printf("Processing capture file: %s\n", capturePath)
	fmt.Printf("Running %d parser(s)...\n", len(toRun))
	for _, parserName := range toRun {
		if err := r.run(parserName); err != nil {
			fmt.Fprintf(os.Stderr, "\nError running parser %q: %v\n", parserName, err)
		}
	}
	r.printSummary()
}

var errHelp = fmt.Errorf("help requested")

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "Usage: %s [options] capture_file\n\nAvailable parsers:\n", filepath.Base(os.Args[0]))
	for _, name := range parserOrder {
		fmt.Fprintf(w, "  %-26s - %s\n", name, parserDescriptions[name])
	}
	fmt.Fprintln(w, "  all                        - Run all parsers")
	fmt.Fprintln(w, "\nOptions:")
	fmt.Fprintln(w, "  -p, --parser VALUE         Parser(s) to run. Can be specified multiple times. Use 'all' to run all parsers.")
	fmt.Fprintln(w, "  -v, --verbose              Increase logging verbosity. Repeats and grouped forms like -vvv are accepted.")
	fmt.Fprintln(w, "  --no-progress              Disable progress bars (accepted for Python CLI compatibility).")
	fmt.Fprintln(w, "  -h, --help                 Show help message.")
}

func parseArgs(args []string) (string, []string, error) {
	var capture string
	var parsers []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return "", nil, errHelp
		case arg == "--no-progress":
			continue
		case arg == "-p" || arg == "--parser":
			i++
			if i >= len(args) {
				return "", nil, fmt.Errorf("%s requires a parser name", arg)
			}
			parsers = append(parsers, args[i])
		case strings.HasPrefix(arg, "--parser="):
			value := strings.TrimPrefix(arg, "--parser=")
			if value == "" {
				return "", nil, fmt.Errorf("--parser requires a parser name")
			}
			parsers = append(parsers, value)
		case strings.HasPrefix(arg, "-p="):
			value := strings.TrimPrefix(arg, "-p=")
			if value == "" {
				return "", nil, fmt.Errorf("-p requires a parser name")
			}
			parsers = append(parsers, value)
		case arg == "-v" || arg == "--verbose":
			continue
		case strings.HasPrefix(arg, "-") && len(arg) > 2 && strings.Trim(arg[1:], "v") == "":
			continue
		case strings.HasPrefix(arg, "-"):
			return "", nil, fmt.Errorf("unknown option %q", arg)
		default:
			if capture != "" {
				return "", nil, fmt.Errorf("unexpected extra argument %q", arg)
			}
			capture = arg
		}
	}
	if capture == "" {
		return "", nil, fmt.Errorf("capture_file is required")
	}
	if len(parsers) == 0 {
		parsers = []string{"all"}
	}
	return capture, parsers, nil
}

func expandParsers(values []string) ([]string, error) {
	for _, v := range values {
		if v == "all" {
			return append([]string(nil), parserOrder...), nil
		}
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if _, ok := parserDescriptions[v]; !ok {
			return nil, fmt.Errorf("unknown parser %q", v)
		}
		out = append(out, v)
	}
	return out, nil
}

func ensureDirs() error {
	for _, dir := range []string{writeDir, logsDir, plotsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) run(parserName string) error {
	switch parserName {
	case "dvbs2-ip":
		return r.runDVBS2IP()
	case "dvbs2-rev-ip":
		return r.runDVBS2RevIP()
	case "dvbs2-mpegts":
		return r.runDVBS2Mpegts()
	case "dvbs2-mpegts-crc":
		return r.runDVBS2MpegtsCRC()
	case "dvbs2-mpegts-newtec":
		return r.runDVBS2MpegtsNewtec()
	case "dvbs2-gse-stdlen-split-ip":
		return r.runDVBS2GSEIP("stdlen-split")
	case "dvbs2-gse-stdlen-std-ip":
		return r.runDVBS2GSEIP("stdlen-std")
	case "dvbs2-gse-len2-split-ip":
		return r.runDVBS2GSEIP("len2-split")
	case "dvbs2-gse-len2-std-ip":
		return r.runDVBS2GSEIP("len2-std")
	default:
		return fmt.Errorf("unknown parser %q", parserName)
	}
}

func (r *runner) runDVBS2IP() error {
	fmt.Println("\n=== Running: DVBS2 -> IP ===")
	dvbs2, err := processDVBS2(r.readName, r.data, nil)
	if err != nil {
		return err
	}
	ip, err := processIPv4(filepath.Base(dvbs2.protocolFile), dvbs2.data)
	if err != nil {
		return err
	}
	r.results["dvbs2-ip"] = map[string]int{"bbframes": dvbs2.bbframes, "ip_packets": estimatePackets(ip.protocolFile)}
	fmt.Printf("  BBFrames found: %d\n", dvbs2.bbframes)
	fmt.Printf("  IP packets found: %d\n", r.results["dvbs2-ip"]["ip_packets"])
	return nil
}

func (r *runner) runDVBS2RevIP() error {
	fmt.Println("\n=== Running: DVBS2 -> Reverse -> IP ===")
	var revInput []byte
	dvbs2, err := processDVBS2(r.readName, r.data, func(frame []byte, _ int, _ int) {
		revInput = append(revInput, processReverseBytes(frame)...)
	})
	if err != nil {
		return err
	}
	revFile := outputPath(filepath.Base(dvbs2.protocolFile), "rev")
	if err := os.WriteFile(revFile, revInput, 0o644); err != nil {
		return err
	}
	ip, err := processIPv4(filepath.Base(revFile), revInput)
	if err != nil {
		return err
	}
	r.results["dvbs2-rev-ip"] = map[string]int{"bbframes": dvbs2.bbframes, "ip_packets": estimatePackets(ip.protocolFile)}
	fmt.Printf("  BBFrames found: %d\n", dvbs2.bbframes)
	fmt.Printf("  IP packets found: %d\n", r.results["dvbs2-rev-ip"]["ip_packets"])
	return nil
}

func (r *runner) runDVBS2Mpegts() error {
	fmt.Println("\n=== Running: DVBS2 -> MPEG-TS ===")
	dvbs2, err := processDVBS2(r.readName, r.data, nil)
	if err != nil {
		return err
	}
	mpegts, err := processMPEGTS(filepath.Base(dvbs2.protocolFile), dvbs2.data)
	if err != nil {
		return err
	}
	r.results["dvbs2-mpegts"] = map[string]int{"bbframes": dvbs2.bbframes, "mpegts_packets": mpegts.packets}
	fmt.Printf("  BBFrames found: %d\n", dvbs2.bbframes)
	fmt.Printf("  MPEG-TS packets found: %d\n", mpegts.packets)
	return nil
}

func (r *runner) runDVBS2MpegtsCRC() error {
	fmt.Println("\n=== Running: DVBS2 -> MPEG-TS (Generic CRC) ===")
	crcParser := newGenericCRC(filepath.Base(outputPath(r.readName, "dvbs2")))
	dvbs2, err := processDVBS2(r.readName, r.data, crcParser.process)
	if err != nil {
		return err
	}
	crc, err := crcParser.finish()
	if err != nil {
		return err
	}
	r.results["dvbs2-mpegts-crc"] = map[string]int{"bbframes": dvbs2.bbframes, "mpegts_packets": crc.packets}
	fmt.Printf("  BBFrames found: %d\n", dvbs2.bbframes)
	fmt.Printf("  MPEG-TS packets found: %d\n", crc.packets)
	return nil
}

func (r *runner) runDVBS2MpegtsNewtec() error {
	fmt.Println("\n=== Running: DVBS2 -> MPEG-TS (Newtec CRC) ===")
	crcParser := newNewtecCRC(filepath.Base(outputPath(r.readName, "dvbs2")))
	dvbs2, err := processDVBS2(r.readName, r.data, crcParser.process)
	if err != nil {
		return err
	}
	crc, err := crcParser.finish()
	if err != nil {
		return err
	}
	r.results["dvbs2-mpegts-newtec"] = map[string]int{"bbframes": dvbs2.bbframes, "mpegts_packets": crc.packets}
	fmt.Printf("  BBFrames found: %d\n", dvbs2.bbframes)
	fmt.Printf("  MPEG-TS packets found: %d\n", crc.packets)
	return nil
}

func (r *runner) runDVBS2GSEIP(variant string) error {
	var desc, protocol string
	var headerLenIncludesHeader, split bool
	switch variant {
	case "stdlen-split":
		desc, protocol, split = "standard length, split frag ID", "stdlen.split.gse", true
	case "stdlen-std":
		desc, protocol = "standard length, standard frag ID", "stdlen.std.gse"
	case "len2-split":
		desc, protocol, headerLenIncludesHeader, split = "hdrlen-2, split frag ID", "len2.split.gse", true, true
	case "len2-std":
		desc, protocol, headerLenIncludesHeader = "hdrlen-2, standard frag ID", "len2.std.gse", true
	default:
		return fmt.Errorf("unknown GSE variant %q", variant)
	}
	parserName := "dvbs2-gse-" + variant + "-ip"
	fmt.Printf("\n=== Running: DVBS2 -> GSE (%s) -> IP ===\n", desc)

	gseProcessor, err := newGSEProcessor(filepath.Base(outputPath(r.readName, "dvbs2")), protocol, headerLenIncludesHeader, split)
	if err != nil {
		return err
	}
	dvbs2, err := processDVBS2(r.readName, r.data, func(frame []byte, _ int, _ int) {
		gseProcessor.process(frame)
	})
	if err != nil {
		_ = gseProcessor.close()
		return err
	}
	gse, err := gseProcessor.finish()
	if err != nil {
		return err
	}
	ip, err := processIPv4(filepath.Base(gse.protocolFile), gse.data)
	if err != nil {
		return err
	}
	result := map[string]int{
		"bbframes":    dvbs2.bbframes,
		"gse_packets": gse.packets,
		"gse_whole":   gse.whole,
		"gse_start":   gse.start,
		"gse_middle":  gse.middle,
		"gse_end":     gse.end,
		"gse_padding": gse.padding,
		"ip_packets":  estimatePackets(ip.protocolFile),
		"reassembled": gse.reassembled,
	}
	r.results[parserName] = result
	fmt.Printf("  BBFrames found: %d\n", dvbs2.bbframes)
	fmt.Printf("  GSE packets found: %d\n", gse.packets)
	fmt.Printf("    - Whole PDUs: %d\n", gse.whole)
	fmt.Printf("    - Start PDUs: %d\n", gse.start)
	fmt.Printf("    - Middle PDUs: %d\n", gse.middle)
	fmt.Printf("    - End PDUs: %d\n", gse.end)
	fmt.Printf("    - Padding: %d\n", gse.padding)
	if split {
		fmt.Printf("    - Reassembled (split frag ID): %d\n", gse.reassembled)
	} else {
		fmt.Printf("    - Reassembled (std frag ID): %d\n", gse.reassembled)
	}
	fmt.Printf("  IP packets found: %d\n", result["ip_packets"])
	return nil
}

func (r *runner) printSummary() {
	fmt.Println("\n======================================================================")
	fmt.Println("SUMMARY OF ALL PARSERS")
	fmt.Println("======================================================================")
	for _, parserName := range parserOrder {
		results, ok := r.results[parserName]
		if !ok {
			continue
		}
		fmt.Printf("\n%s:\n", parserName)
		keys := make([]string, 0, len(results))
		for k := range results {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %s: %d\n", k, results[k])
		}
	}
}

func processDVBS2(readName string, data []byte, chained func([]byte, int, int)) (dvbs2Result, error) {
	outPath := outputPath(readName, "dvbs2")
	skipPath := outputPath(readName, "not_dvbs2")
	logPath := logPath(readName, "dvbs2")
	out, err := os.Create(outPath)
	if err != nil {
		return dvbs2Result{}, err
	}
	defer out.Close()
	skips, err := os.Create(skipPath)
	if err != nil {
		return dvbs2Result{}, err
	}
	defer skips.Close()
	log, _ := os.Create(logPath)
	if log != nil {
		defer log.Close()
	}

	var res dvbs2Result
	res.protocolFile = outPath
	prevFrameEnd := 0
	for pos := 0; pos < len(data); {
		frame, ok := parseBBFrameAt(data, pos)
		if !ok {
			pos++
			res.bytesSkipped++
			res.bytesSearched++
			continue
		}
		res.bbframes++
		if frame.crcEncoded {
			res.crcEncodedBBFrames++
		}
		if prevFrameEnd <= frame.start {
			skipped := data[prevFrameEnd:frame.start]
			if bytes.Equal(skipped, []byte{0}) {
				res.zeroSkips++
			} else if len(skipped) > 0 {
				_, _ = skips.Write(skipped)
			}
		}
		_, _ = out.Write(frame.payload)
		res.data = append(res.data, frame.payload...)
		if chained != nil {
			chained(frame.payload, frame.uplBytes, frame.syncDistance)
		}
		prevFrameEnd = frame.end
		res.bytesSearched += frame.end - frame.start
		pos = frame.end
	}
	if prevFrameEnd < len(data) {
		_, _ = skips.Write(data[prevFrameEnd:])
	}
	return res, nil
}

func parseBBFrameAt(data []byte, pos int) (bbFrame, bool) {
	if pos+bbHeaderLen > len(data) {
		return bbFrame{}, false
	}
	header := data[pos : pos+bbHeaderLen]
	upl := int(binary.BigEndian.Uint16(header[2:4]))
	dfl := int(binary.BigEndian.Uint16(header[4:6]))
	syncd := int(binary.BigEndian.Uint16(header[7:9]))
	if upl%8 != 0 || dfl <= 0 || dfl > 58112 || dfl%8 != 0 {
		return bbFrame{}, false
	}
	payloadLen := dfl / 8
	end := pos + bbHeaderLen + payloadLen
	if end > len(data) {
		return bbFrame{}, false
	}
	if crc8DVBS2(header[:9]) != header[9] || bytes.Equal(header, make([]byte, bbHeaderLen)) {
		return bbFrame{}, false
	}
	frameBytes := data[pos:end]
	payload := frameBytes[bbHeaderLen:]
	crcEncoded := false
	if len(frameBytes) >= 4 {
		calc := crc32MPEG2(frameBytes[:len(frameBytes)-4], 0)
		val := binary.BigEndian.Uint32(frameBytes[len(frameBytes)-4:])
		if calc == val {
			crcEncoded = true
			payload = frameBytes[bbHeaderLen : len(frameBytes)-4]
		}
	}
	return bbFrame{
		start:        pos,
		end:          end,
		uplBytes:     upl / 8,
		syncDistance: syncd / 8,
		payload:      append([]byte(nil), payload...),
		crcEncoded:   crcEncoded,
	}, true
}

func processReverseBytes(data []byte) []byte {
	flipped := append([]byte(nil), data...)
	for i := 0; i+1 < len(flipped); i += 2 {
		flipped[i], flipped[i+1] = flipped[i+1], flipped[i]
	}
	if len(flipped) <= 2 {
		return nil
	}
	return flipped[2:]
}

func processIPv4(readName string, data []byte) (ipResult, error) {
	outPath := outputPath(readName, "ip")
	skipPath := outputPath(readName, "not_ip")
	pcapPath := outputPath(readName, "ip.pcap")
	out, err := os.Create(outPath)
	if err != nil {
		return ipResult{}, err
	}
	defer out.Close()
	skips, err := os.Create(skipPath)
	if err != nil {
		return ipResult{}, err
	}
	defer skips.Close()
	pcap, err := os.Create(pcapPath)
	if err != nil {
		return ipResult{}, err
	}
	defer pcap.Close()
	if err := writePCAPHeader(pcap); err != nil {
		return ipResult{}, err
	}

	var res ipResult
	res.protocolFile = outPath
	res.pcapFile = pcapPath
	endLastValid := 0
	for pos := 0; pos < len(data); {
		if data[pos]>>4 != 4 {
			pos++
			res.bytesSkipped++
			res.bytesSearched++
			continue
		}
		packetLen, ok := validIPv4Packet(data[pos:])
		if !ok {
			pos++
			res.bytesSkipped++
			res.bytesSearched++
			continue
		}
		pkt := data[pos : pos+packetLen]
		_, _ = out.Write(pkt)
		_ = writePCAPPacket(pcap, pkt)
		res.data = append(res.data, pkt...)
		res.packets++
		if endLastValid <= pos {
			_, _ = skips.Write(data[endLastValid:pos])
		}
		pos += packetLen
		endLastValid = pos
		res.bytesSearched += packetLen
	}
	if endLastValid < len(data) {
		_, _ = skips.Write(data[endLastValid:])
	}
	return res, nil
}

func validIPv4Packet(data []byte) (int, bool) {
	if len(data) < 20 {
		return 0, false
	}
	version := data[0] >> 4
	ihl := int(data[0]&0x0f) * 4
	if version != 4 || ihl < 20 || len(data) < ihl {
		return 0, false
	}
	totalLen := int(binary.BigEndian.Uint16(data[2:4]))
	if totalLen < ihl || totalLen > len(data) {
		return 0, false
	}
	header := append([]byte(nil), data[:ihl]...)
	original := binary.BigEndian.Uint16(header[10:12])
	header[10], header[11] = 0, 0
	if ipv4Checksum(header) != original {
		return 0, false
	}
	return totalLen, true
}

func ipv4Checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	if len(header)%2 == 1 {
		sum += uint32(header[len(header)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func processMPEGTS(readName string, data []byte) (mpegtsResult, error) {
	outPath := outputPath(readName, "mpegts")
	skipPath := outputPath(readName, "not_mpegts")
	out, err := os.Create(outPath)
	if err != nil {
		return mpegtsResult{}, err
	}
	defer out.Close()
	skips, err := os.Create(skipPath)
	if err != nil {
		return mpegtsResult{}, err
	}
	defer skips.Close()

	var res mpegtsResult
	res.protocolFile = outPath
	numSkipped := 0
	for i := 0; i <= len(data)-mpegFrameSize; {
		window := data[i : i+mpegFrameSize]
		if validMPEGTS(window) {
			res.headers++
			if numSkipped > 0 {
				_, _ = skips.Write(data[i-numSkipped : i])
			}
			_, _ = out.Write(window)
			res.data = append(res.data, window...)
			numSkipped = 0
			i += mpegFrameSize
			res.packets++
			res.bytesSearched += mpegFrameSize
		} else {
			i++
			numSkipped++
			res.bytesSkipped++
			res.bytesSearched++
		}
		if i > len(data)-mpegFrameSize {
			cutoff := len(data) - i
			if cutoff > 0 {
				res.bytesSkipped += cutoff
				res.bytesSearched += cutoff
				numSkipped += cutoff
			}
			break
		}
	}
	if len(data) < mpegFrameSize {
		res.bytesSkipped = len(data)
		res.bytesSearched = len(data)
		numSkipped = len(data)
	}
	if numSkipped > 0 {
		start := len(data) - numSkipped
		if start < 0 {
			start = 0
		}
		_, _ = skips.Write(data[start:])
	}
	return res, nil
}

func validMPEGTS(pkt []byte) bool {
	if len(pkt) != mpegFrameSize || pkt[0] != 0x47 {
		return false
	}
	afc := (pkt[3] >> 4) & 0x3
	if afc == 2 || afc == 3 {
		afLen := int(pkt[4])
		return 5+afLen <= len(pkt)
	}
	return true
}

type genericCRC struct {
	outPath     string
	skipPath    string
	out         bytes.Buffer
	prevCRC     byte
	prevTrailer []byte
	packets     int
	searched    int
	skipped     int
}

func newGenericCRC(readName string) *genericCRC {
	return &genericCRC{outPath: outputPath(readName, "crc"), skipPath: outputPath(readName, "not_crc")}
}

func (g *genericCRC) process(dataField []byte, upl int, _ int) {
	if upl != mpegFrameSize {
		return
	}
	stream := append(append([]byte(nil), g.prevTrailer...), dataField...)
	for len(stream) >= upl {
		withCRC := stream[:upl]
		userPacket := withCRC[1:upl]
		if g.prevCRC == withCRC[0] {
			g.out.WriteByte(0x47)
			g.out.Write(userPacket)
			g.packets++
		} else {
			g.skipped += upl
		}
		stream = stream[upl:]
		g.searched += upl
		g.prevCRC = crc8DVBS2(userPacket)
	}
	g.prevTrailer = append(g.prevTrailer[:0], stream...)
}

func (g *genericCRC) finish() (crcResult, error) {
	if err := os.WriteFile(g.outPath, g.out.Bytes(), 0o644); err != nil {
		return crcResult{}, err
	}
	_ = os.WriteFile(g.skipPath, nil, 0o644)
	return crcResult{protocolFile: g.outPath, data: g.out.Bytes(), packets: g.packets, bytesSearched: g.searched, bytesSkipped: g.skipped}, nil
}

type newtecCRC struct {
	outPath     string
	skipPath    string
	out         bytes.Buffer
	prevCRC     byte
	prevTrailer []byte
	packets     int
	searched    int
	skipped     int
}

func newNewtecCRC(readName string) *newtecCRC {
	return &newtecCRC{outPath: outputPath(readName, "newtec.crc"), skipPath: outputPath(readName, "not_newtec.crc")}
}

func (n *newtecCRC) process(dataField []byte, _ int, syncDistance int) {
	buffer := append(append([]byte(nil), n.prevTrailer...), dataField...)
	pos := 0
	for pos+mpegFrameSize <= len(buffer) {
		if syncDistance == 187 && pos == 0 && len(dataField) >= syncDistance {
			n.prevCRC = crc8DVBS2(dataField[:syncDistance])
			n.out.WriteByte(0x47)
			n.out.Write(dataField[:syncDistance])
		} else if syncDistance+len(n.prevTrailer) == 188 && pos == 0 && len(buffer) >= 188 {
			n.prevCRC = crc8DVBS2(buffer[1:188])
			n.out.WriteByte(0x47)
			n.out.Write(buffer[1:188])
		}
		if pos < len(n.prevTrailer)+syncDistance {
			pos = len(n.prevTrailer) + syncDistance
			if pos > len(buffer) {
				pos = len(buffer)
			}
			continue
		}
		if n.prevCRC == buffer[pos] {
			n.out.WriteByte(0x47)
			n.out.Write(buffer[pos+1 : pos+188])
			n.packets++
		} else {
			n.skipped += 188
			n.out.WriteByte(0x47)
			n.out.Write(buffer[pos+1 : pos+188])
		}
		n.searched += 188
		n.prevCRC = crc8DVBS2(buffer[pos+1 : pos+188])
		pos += 188
	}
	if pos > len(buffer) {
		pos = len(buffer)
	}
	n.prevTrailer = append(n.prevTrailer[:0], buffer[pos:]...)
}

func (n *newtecCRC) finish() (crcResult, error) {
	if err := os.WriteFile(n.outPath, n.out.Bytes(), 0o644); err != nil {
		return crcResult{}, err
	}
	_ = os.WriteFile(n.skipPath, nil, 0o644)
	return crcResult{protocolFile: n.outPath, data: n.out.Bytes(), packets: n.packets, bytesSearched: n.searched, bytesSkipped: n.skipped}, nil
}

func processGSE(readName string, data []byte, protocol string, hdrLenIncludesHeader, split bool) (gseResult, error) {
	processor, err := newGSEProcessor(readName, protocol, hdrLenIncludesHeader, split)
	if err != nil {
		return gseResult{}, err
	}
	processor.process(data)
	return processor.finish()
}

func newGSEProcessor(readName, protocol string, hdrLenIncludesHeader, split bool) (*gseProcessor, error) {
	outPath := outputPath(readName, protocol)
	skipPath := outputPath(readName, "not_"+protocol)
	cachePath := outputPath(readName, protocol+".cache")
	out, err := os.Create(outPath)
	if err != nil {
		return nil, err
	}
	skips, err := os.Create(skipPath)
	if err != nil {
		_ = out.Close()
		return nil, err
	}
	cacheOut, err := os.Create(cachePath)
	if err != nil {
		_ = out.Close()
		_ = skips.Close()
		return nil, err
	}

	return &gseProcessor{
		result:               gseResult{protocolFile: outPath, cacheFile: cachePath, protocolCounts: map[uint16]int{}},
		out:                  out,
		skips:                skips,
		cacheOut:             cacheOut,
		cache:                newFragmentCache(),
		hdrLenIncludesHeader: hdrLenIncludesHeader,
		split:                split,
	}, nil
}

func (g *gseProcessor) process(data []byte) {
	for pos := 0; pos < len(data); {
		pkt, ok := parseGSEPacket(data[pos:], g.hdrLenIncludesHeader, false, false)
		if !ok {
			if g.hdrLenIncludesHeader {
				if advanced := hdrlenRawPayloadAdvance(data[pos:]); advanced > 0 && pos+advanced < len(data) {
					if unsafePkt, unsafeOK := parseGSEPacket(data[pos+advanced:], g.hdrLenIncludesHeader, false, true); unsafeOK {
						g.countPacket(unsafePkt)
						g.result.bytesSearched += advanced + unsafePkt.consumed
						pos += advanced + unsafePkt.consumed
						continue
					}
				} else if unsafePkt, unsafeOK := parseGSEPacket(data[pos:], g.hdrLenIncludesHeader, false, true); unsafeOK {
					g.countPacket(unsafePkt)
					g.result.bytesSearched += unsafePkt.consumed
					pos += unsafePkt.consumed
					continue
				}
			}
			pos++
			g.result.bytesSkipped++
			g.result.bytesSearched++
			continue
		}
		g.countPacket(pkt)
		g.result.bytesSearched += pkt.consumed
		if !pkt.padding {
			if pkt.se == 3 {
				_, _ = g.out.Write(pkt.data)
				g.result.data = append(g.result.data, pkt.data...)
				g.result.protocolCounts[pkt.protocolType]++
			} else {
				g.result.bytesSkipped += len(pkt.data)
				cachePkt := pkt
				if g.split {
					if splitPkt, splitOK := parseGSEPacket(data[pos:pos+pkt.consumed], g.hdrLenIncludesHeader, true, false); splitOK {
						cachePkt = splitPkt
					}
				}
				if frag := g.cache.update(cachePkt); frag != nil {
					_, _ = g.cacheOut.Write(frag)
					_, _ = g.out.Write(frag)
					g.result.data = append(g.result.data, frag...)
					g.result.bytesSkipped -= len(frag)
				}
			}
		}
		pos += pkt.consumed
	}
}

func hdrlenRawPayloadAdvance(data []byte) int {
	if len(data) < 2 {
		return 0
	}
	se := int(data[0] >> 6)
	lti := int((data[0] >> 4) & 0x03)
	gseLen := int(data[0]&0x0f)<<8 | int(data[1])
	if se == 0 && lti == 0 && gseLen == 0 {
		return 0
	}
	payloadLen := gseLen - 2
	if payloadLen < 0 {
		return 2
	}
	if len(data) < 2+payloadLen {
		return 0
	}
	return 2 + payloadLen
}

func (g *gseProcessor) countPacket(pkt gsePacket) {
	g.result.packets++
	switch pkt.se {
	case 0:
		if pkt.padding {
			g.result.padding++
		} else {
			g.result.middle++
		}
	case 1:
		g.result.end++
	case 2:
		g.result.start++
	case 3:
		g.result.whole++
	}
}

func (g *gseProcessor) finish() (gseResult, error) {
	g.result.reassembled = g.cache.numReassembled
	return g.result, g.close()
}

func (g *gseProcessor) close() error {
	var firstErr error
	for _, file := range []*os.File{g.out, g.skips, g.cacheOut} {
		if file == nil {
			continue
		}
		if err := file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func parseGSEPacket(data []byte, hdrLenIncludesHeader, split, unsafe bool) (gsePacket, bool) {
	if len(data) < 2 {
		return gsePacket{}, false
	}
	se := int(data[0] >> 6)
	lti := int((data[0] >> 4) & 0x03)
	gseLen := int(data[0]&0x0f)<<8 | int(data[1])
	if se == 0 && lti == 0 && gseLen == 0 {
		return gsePacket{se: se, lti: lti, length: gseLen, padding: true, consumed: 2}, true
	}
	payloadLen := gseLen
	if hdrLenIncludesHeader {
		payloadLen = gseLen - 2
	}
	if payloadLen < 0 || len(data) < 2+payloadLen {
		return gsePacket{}, false
	}
	payload := data[2 : 2+payloadLen]
	pkt := gsePacket{se: se, lti: lti, length: gseLen, payload: payload, consumed: 2 + payloadLen}
	if !parseGSEPayload(&pkt, split, unsafe) {
		return gsePacket{}, false
	}
	return pkt, true
}

func parseGSEPayload(pkt *gsePacket, split, unsafe bool) bool {
	payload := pkt.payload
	labelLen := 0
	lti := pkt.lti
	if unsafe {
		lti = 2
	}
	switch lti {
	case 0:
		labelLen = 6
	case 1:
		labelLen = 3
	}
	switch pkt.se {
	case 3:
		if len(payload) < 2+labelLen {
			return false
		}
		pkt.protocolType = binary.BigEndian.Uint16(payload[:2])
		pkt.data = payload[2+labelLen:]
	case 2:
		if len(payload) < 5+labelLen {
			return false
		}
		pkt.fragID = int(payload[0])
		if split {
			pkt.fragID = int(payload[0] >> 2)
		}
		pkt.totalLength = int(binary.BigEndian.Uint16(payload[1:3]))
		pkt.protocolType = binary.BigEndian.Uint16(payload[3:5])
		start := 5 + labelLen
		if split && pkt.protocolType == 2 && len(payload) >= start+3 {
			start += 3
		}
		if start > len(payload) {
			return false
		}
		pkt.data = payload[start:]
	case 0:
		if len(payload) < 1 {
			return false
		}
		pkt.fragID = int(payload[0])
		if split {
			pkt.fragID = int(payload[0] >> 2)
		}
		pkt.data = payload[1:]
	case 1:
		if len(payload) < 5 {
			return false
		}
		pkt.fragID = int(payload[0])
		if split {
			pkt.fragID = int(payload[0] >> 2)
		}
		pkt.data = payload[1 : len(payload)-4]
		pkt.crc = payload[len(payload)-4:]
	default:
		return false
	}
	return true
}

func crc8DVBS2(data []byte) byte {
	var crc byte
	for _, b := range data {
		crc ^= b
		for i := 0; i < 8; i++ {
			if crc&0x80 != 0 {
				crc = (crc << 1) ^ 0xd5
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func crc32MPEG2(data []byte, crc uint32) uint32 {
	for _, b := range data {
		crc ^= uint32(b) << 24
		for i := 0; i < 8; i++ {
			if crc&0x80000000 == 0 {
				crc <<= 1
			} else {
				crc = (crc << 1) ^ 0x04c11db7
			}
		}
	}
	return crc
}

func writePCAPHeader(w io.Writer) error {
	fields := []any{
		uint32(0xa1b2c3d4),
		uint16(2),
		uint16(4),
		uint32(0),
		uint32(0),
		uint32(65535),
		uint32(101),
	}
	for _, field := range fields {
		if err := binary.Write(w, binary.BigEndian, field); err != nil {
			return err
		}
	}
	return nil
}

func writePCAPPacket(w io.Writer, pkt []byte) error {
	now := time.Now()
	header := []uint32{uint32(now.Unix()), uint32(now.Nanosecond() / 1000), uint32(len(pkt)), uint32(len(pkt))}
	for _, field := range header {
		if err := binary.Write(w, binary.BigEndian, field); err != nil {
			return err
		}
	}
	_, err := w.Write(pkt)
	return err
}

func estimatePackets(filename string) int {
	stat, err := os.Stat(filename)
	if err != nil || stat.Size() == 0 {
		return 0
	}
	return int(stat.Size() / 500)
}

func outputPath(readName, protocol string) string {
	return filepath.Join(writeDir, filepath.Base(readName)+"."+protocol)
}

func logPath(readName, protocol string) string {
	return filepath.Join(logsDir, filepath.Base(readName)+"."+protocol+".log")
}
