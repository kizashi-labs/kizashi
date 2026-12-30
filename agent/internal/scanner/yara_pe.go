package scanner

import (
	"encoding/binary"
	"strings"
)

// yara_pe.go は YARA の pe モジュールの一部を、手書きの寛容な PE ヘッダ解析で
// 提供する。
//
// 同期元（Yara-Rules/rules）で pe を使うルールは 8,217 本あり、ほぼ全部が
// `$a at pe.entry_point`（PEiD 系の詰め物・コンパイラ判定）だった。走査器が
// pe を扱わないあいだ、これらは読み込まれず、その走査では調べていなかった。
//
// 扱う項目:
//
//	entry_point（ファイル上の位置）・entry_point_raw（RVA）・machine・
//	number_of_sections・timestamp・characteristics・image_base・subsystem・
//	linker_version.major/minor・sections[i].name/virtual_address/virtual_size/
//	raw_data_offset/raw_data_size/characteristics・imports(dll, func)・
//	imports(dll)（個数）・exports(name)・is_dll()・is_32bit()・is_64bit()・定数
//
// 扱わない（ルールを読み込まない）: resources・version_info・imphash・overlay・
// signatures・rich_signature・序数での imports / exports ほか。
//
// ★PE でない・壊れていて読めない値は「未定」（一致に数えない）。debug/pe は
// 壊れた PE（マルウェアに多い）で全体を読めなくなるので使わず、読めた所まで使う。

type peSection struct {
	name                        string
	virtualAddress, virtualSize uint32
	rawOffset, rawSize          uint32
	characteristics             uint32
}

type peImport struct {
	dll, fn string
}

type peInfo struct {
	ok                   bool
	machine              uint16
	numberOfSections     uint16
	timestamp            uint32
	characteristics      uint16
	is64                 bool
	entryRVA             uint32
	entryOffset          int64
	entryOK              bool
	imageBase            uint64
	subsystem            uint16
	linkerMajor          uint8
	linkerMinor          uint8
	sections             []peSection
	imports              []peImport
	exports              []string
	importsOK, exportsOK bool
}

var peConstants = map[string]int64{
	"MACHINE_UNKNOWN": 0x0, "MACHINE_I386": 0x14c, "MACHINE_AMD64": 0x8664,
	"MACHINE_IA64": 0x200, "MACHINE_ARM": 0x1c0, "MACHINE_ARMNT": 0x1c4,
	"MACHINE_ARM64": 0xaa64, "MACHINE_THUMB": 0x1c2, "MACHINE_POWERPC": 0x1f0,

	"RELOCS_STRIPPED": 0x0001, "EXECUTABLE_IMAGE": 0x0002, "LINE_NUMS_STRIPPED": 0x0004,
	"LOCAL_SYMS_STRIPPED": 0x0008, "AGGRESIVE_WS_TRIM": 0x0010, "LARGE_ADDRESS_AWARE": 0x0020,
	"BYTES_REVERSED_LO": 0x0080, "MACHINE_32BIT": 0x0100, "DEBUG_STRIPPED": 0x0200,
	"REMOVABLE_RUN_FROM_SWAP": 0x0400, "NET_RUN_FROM_SWAP": 0x0800, "SYSTEM": 0x1000,
	"DLL": 0x2000, "UP_SYSTEM_ONLY": 0x4000, "BYTES_REVERSED_HI": 0x8000,

	"SUBSYSTEM_UNKNOWN": 0, "SUBSYSTEM_NATIVE": 1, "SUBSYSTEM_WINDOWS_GUI": 2,
	"SUBSYSTEM_WINDOWS_CUI": 3, "SUBSYSTEM_OS2_CUI": 5, "SUBSYSTEM_POSIX_CUI": 7,
	"SUBSYSTEM_NATIVE_WINDOWS": 8, "SUBSYSTEM_WINDOWS_CE_GUI": 9,
	"SUBSYSTEM_EFI_APPLICATION": 10, "SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER": 11,
	"SUBSYSTEM_EFI_RUNTIME_DRIVER": 12, "SUBSYSTEM_EFI_ROM_IMAGE": 13,
	"SUBSYSTEM_XBOX": 14, "SUBSYSTEM_WINDOWS_BOOT_APPLICATION": 16,

	"SECTION_CNT_CODE": 0x20, "SECTION_CNT_INITIALIZED_DATA": 0x40,
	"SECTION_CNT_UNINITIALIZED_DATA": 0x80, "SECTION_MEM_DISCARDABLE": 0x02000000,
	"SECTION_MEM_SHARED": 0x10000000, "SECTION_MEM_EXECUTE": 0x20000000,
	"SECTION_MEM_READ": 0x40000000, "SECTION_MEM_WRITE": 0x80000000,
}

type peReader struct{ b []byte }

func (r peReader) u16(off int64) (uint16, bool) {
	if off < 0 || off > int64(len(r.b))-2 {
		return 0, false
	}
	return binary.LittleEndian.Uint16(r.b[off:]), true
}

func (r peReader) u32(off int64) (uint32, bool) {
	if off < 0 || off > int64(len(r.b))-4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(r.b[off:]), true
}

func (r peReader) u64(off int64) (uint64, bool) {
	if off < 0 || off > int64(len(r.b))-8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(r.b[off:]), true
}

func (r peReader) cstr(off int64, max int) (string, bool) {
	if off < 0 || off >= int64(len(r.b)) {
		return "", false
	}
	end := off
	for end < int64(len(r.b)) && end-off < int64(max) {
		if r.b[end] == 0 {
			return string(r.b[off:end]), true
		}
		end++
	}
	return "", false
}

// parsePE reads what it can of a PE image. ok is false when data is not a PE.
func parsePE(data []byte) *peInfo {
	r := peReader{data}
	p := &peInfo{}
	if mz, ok := r.u16(0); !ok || mz != 0x5A4D {
		return p
	}
	lfanew32, ok := r.u32(0x3C)
	if !ok {
		return p
	}
	lfanew := int64(lfanew32)
	if sig, ok := r.u32(lfanew); !ok || sig != 0x00004550 {
		return p
	}
	fh := lfanew + 4
	var ok1, ok2, ok3, ok4 bool
	p.machine, ok1 = r.u16(fh)
	p.numberOfSections, ok2 = r.u16(fh + 2)
	p.timestamp, ok3 = r.u32(fh + 4)
	optSize, ok4 := r.u16(fh + 16)
	var ok5 bool
	p.characteristics, ok5 = r.u16(fh + 18)
	if !(ok1 && ok2 && ok3 && ok4 && ok5) {
		return p
	}
	opt := fh + 20
	magic, ok := r.u16(opt)
	if !ok {
		return p
	}
	p.ok = true
	p.is64 = magic == 0x20b
	if opt+3 < int64(len(data)) {
		p.linkerMajor, p.linkerMinor = data[opt+2], data[opt+3]
	}
	var fileAlign uint32
	var ddBase int64
	var numDD uint32
	if ep, ok := r.u32(opt + 16); ok {
		p.entryRVA = ep
	}
	if p.is64 {
		p.imageBase, _ = r.u64(opt + 24)
		fileAlign, _ = r.u32(opt + 36)
		p.subsystem, _ = r.u16(opt + 68)
		numDD, _ = r.u32(opt + 108)
		ddBase = opt + 112
	} else {
		ib, _ := r.u32(opt + 28)
		p.imageBase = uint64(ib)
		fileAlign, _ = r.u32(opt + 36)
		p.subsystem, _ = r.u16(opt + 68)
		numDD, _ = r.u32(opt + 92)
		ddBase = opt + 96
	}
	secTab := opt + int64(optSize)
	n := int(p.numberOfSections)
	if n > 96 {
		n = 96 // YARA と同じ上限
	}
	for i := 0; i < n; i++ {
		off := secTab + int64(i)*40
		if off+40 > int64(len(data)) {
			break
		}
		name := string(data[off : off+8])
		if k := strings.IndexByte(name, 0); k >= 0 {
			name = name[:k]
		}
		s := peSection{name: name}
		s.virtualSize, _ = r.u32(off + 8)
		s.virtualAddress, _ = r.u32(off + 12)
		s.rawSize, _ = r.u32(off + 16)
		s.rawOffset, _ = r.u32(off + 20)
		s.characteristics, _ = r.u32(off + 36)
		p.sections = append(p.sections, s)
	}
	align := fileAlign
	if align > 0x200 || align == 0 {
		align = 0x200
	}
	p.entryOffset, p.entryOK = p.rvaToOffset(p.entryRVA, align, int64(len(data)))

	dd := func(i uint32) (uint32, uint32, bool) {
		if i >= numDD {
			return 0, 0, false
		}
		rva, ok1 := r.u32(ddBase + int64(i)*8)
		size, ok2 := r.u32(ddBase + int64(i)*8 + 4)
		return rva, size, ok1 && ok2 && rva != 0
	}
	if rva, _, ok := dd(1); ok {
		p.imports, p.importsOK = p.readImports(r, rva, align)
	} else {
		p.importsOK = true // 取り込みが無い PE
	}
	if rva, _, ok := dd(0); ok {
		p.exports, p.exportsOK = p.readExports(r, rva, align)
	} else {
		p.exportsOK = true
	}
	return p
}

// rvaToOffset maps an RVA to a file offset, following YARA's pe_rva_to_offset
// (PointerToRawData を 0x200 以下の FileAlignment で切り下げる)。
func (p *peInfo) rvaToOffset(rva, align uint32, size int64) (int64, bool) {
	best := -1
	for i, s := range p.sections {
		span := s.virtualSize
		if s.rawSize > span {
			span = s.rawSize
		}
		if rva >= s.virtualAddress && rva-s.virtualAddress < span {
			if best < 0 || s.virtualAddress > p.sections[best].virtualAddress {
				best = i
			}
		}
	}
	var off int64
	if best < 0 {
		off = int64(rva) // ヘッダの中（どのセクションにも入らない）
	} else {
		s := p.sections[best]
		raw := s.rawOffset - s.rawOffset%align
		off = int64(raw) + int64(rva-s.virtualAddress)
	}
	if off < 0 || off >= size {
		return 0, false
	}
	return off, true
}

const peMaxImports = 16384

func (p *peInfo) readImports(r peReader, rva, align uint32) ([]peImport, bool) {
	off, ok := p.rvaToOffset(rva, align, int64(len(r.b)))
	if !ok {
		return nil, false
	}
	var out []peImport
	for d := 0; d < 1024; d++ {
		desc := off + int64(d)*20
		oft, ok1 := r.u32(desc)
		nameRVA, ok2 := r.u32(desc + 12)
		ft, ok3 := r.u32(desc + 16)
		if !(ok1 && ok2 && ok3) {
			return out, false
		}
		if oft == 0 && nameRVA == 0 && ft == 0 {
			return out, true
		}
		nameOff, ok := p.rvaToOffset(nameRVA, align, int64(len(r.b)))
		if !ok {
			continue
		}
		dll, ok := r.cstr(nameOff, 256)
		if !ok {
			continue
		}
		thunk := oft
		if thunk == 0 {
			thunk = ft
		}
		tOff, ok := p.rvaToOffset(thunk, align, int64(len(r.b)))
		if !ok {
			continue
		}
		for i := 0; len(out) < peMaxImports; i++ {
			var entry uint64
			var byOrdinal bool
			if p.is64 {
				v, ok := r.u64(tOff + int64(i)*8)
				if !ok || v == 0 {
					break
				}
				entry, byOrdinal = v, v&(1<<63) != 0
			} else {
				v, ok := r.u32(tOff + int64(i)*4)
				if !ok || v == 0 {
					break
				}
				entry, byOrdinal = uint64(v), v&(1<<31) != 0
			}
			if byOrdinal {
				continue // 序数での取り込みは名前で照合できない
			}
			hn, ok := p.rvaToOffset(uint32(entry&0x7fffffff), align, int64(len(r.b))) // #nosec G115 -- 下位 31 ビット
			if !ok {
				continue
			}
			fn, ok := r.cstr(hn+2, 512)
			if !ok {
				continue
			}
			out = append(out, peImport{dll: dll, fn: fn})
		}
	}
	return out, true
}

func (p *peInfo) readExports(r peReader, rva, align uint32) ([]string, bool) {
	off, ok := p.rvaToOffset(rva, align, int64(len(r.b)))
	if !ok {
		return nil, false
	}
	numNames, ok1 := r.u32(off + 24)
	namesRVA, ok2 := r.u32(off + 32)
	if !ok1 || !ok2 {
		return nil, false
	}
	if numNames > peMaxImports {
		numNames = peMaxImports
	}
	tab, ok := p.rvaToOffset(namesRVA, align, int64(len(r.b)))
	if !ok {
		return nil, numNames == 0
	}
	var out []string
	for i := uint32(0); i < numNames; i++ {
		nr, ok := r.u32(tab + int64(i)*4)
		if !ok {
			return out, false
		}
		no, ok := p.rvaToOffset(nr, align, int64(len(r.b)))
		if !ok {
			continue
		}
		if s, ok := r.cstr(no, 512); ok {
			out = append(out, s)
		}
	}
	return out, true
}

// ─── 条件の節 ─────────────────────────────────────────────────

func (c *evalCtx) peInfo() *peInfo {
	if c.sd == nil {
		return parsePE(c.data)
	}
	if c.sd.pe == nil {
		c.sd.pe = parsePE(c.data)
	}
	return c.sd.pe
}

// nPEInt は pe の整数の項目。
type nPEInt struct{ field string }

func (n *nPEInt) evalI(c *evalCtx) (int64, bool) {
	p := c.peInfo()
	if !p.ok {
		return 0, false
	}
	switch n.field {
	case "entry_point":
		return p.entryOffset, p.entryOK
	case "entry_point_raw":
		return int64(p.entryRVA), true
	case "machine":
		return int64(p.machine), true
	case "number_of_sections":
		return int64(p.numberOfSections), true
	case "timestamp":
		return int64(p.timestamp), true
	case "characteristics":
		return int64(p.characteristics), true
	case "image_base":
		return int64(p.imageBase), true // #nosec G115 -- YARA も int64 で扱う
	case "subsystem":
		return int64(p.subsystem), true
	case "linker_version.major":
		return int64(p.linkerMajor), true
	case "linker_version.minor":
		return int64(p.linkerMinor), true
	}
	return 0, false
}

var peIntFields = map[string]bool{
	"entry_point": true, "entry_point_raw": true, "machine": true, "number_of_sections": true,
	"timestamp": true, "characteristics": true, "image_base": true, "subsystem": true,
	"linker_version.major": true, "linker_version.minor": true,
}

type nPESectionInt struct {
	idx   intNode
	field string
}

func (n *nPESectionInt) section(c *evalCtx) (peSection, bool) {
	p := c.peInfo()
	i, ok := n.idx.evalI(c)
	if !p.ok || !ok || i < 0 || i >= int64(len(p.sections)) {
		return peSection{}, false
	}
	return p.sections[i], true
}

func (n *nPESectionInt) evalI(c *evalCtx) (int64, bool) {
	s, ok := n.section(c)
	if !ok {
		return 0, false
	}
	switch n.field {
	case "virtual_address":
		return int64(s.virtualAddress), true
	case "virtual_size":
		return int64(s.virtualSize), true
	case "raw_data_offset":
		return int64(s.rawOffset), true
	case "raw_data_size":
		return int64(s.rawSize), true
	case "characteristics":
		return int64(s.characteristics), true
	}
	return 0, false
}

var peSectionIntFields = map[string]bool{
	"virtual_address": true, "virtual_size": true, "raw_data_offset": true,
	"raw_data_size": true, "characteristics": true,
}

type nPESectionName struct{ sec *nPESectionInt }

func (n *nPESectionName) evalS(c *evalCtx) (string, bool) {
	s, ok := n.sec.section(c)
	return s.name, ok
}

type nPEImports struct{ dll, fn string }

func (n *nPEImports) evalB(c *evalCtx) tri {
	p := c.peInfo()
	if !p.ok || !p.importsOK {
		return triUndef
	}
	for _, im := range p.imports {
		if strings.EqualFold(im.dll, n.dll) && im.fn == n.fn {
			return triTrue
		}
	}
	return triFalse
}

type nPEImportCount struct{ dll string }

func (n *nPEImportCount) evalI(c *evalCtx) (int64, bool) {
	p := c.peInfo()
	if !p.ok || !p.importsOK {
		return 0, false
	}
	k := int64(0)
	for _, im := range p.imports {
		if strings.EqualFold(im.dll, n.dll) {
			k++
		}
	}
	return k, true
}

type nPEExports struct{ name string }

func (n *nPEExports) evalB(c *evalCtx) tri {
	p := c.peInfo()
	if !p.ok || !p.exportsOK {
		return triUndef
	}
	for _, e := range p.exports {
		if strings.EqualFold(e, n.name) {
			return triTrue
		}
	}
	return triFalse
}

type nPEPredicate struct{ name string }

func (n *nPEPredicate) evalB(c *evalCtx) tri {
	p := c.peInfo()
	if !p.ok {
		return triUndef
	}
	switch n.name {
	case "is_dll":
		return triOf(p.characteristics&0x2000 != 0)
	case "is_32bit":
		return triOf(!p.is64)
	case "is_64bit":
		return triOf(p.is64)
	}
	return triUndef
}
