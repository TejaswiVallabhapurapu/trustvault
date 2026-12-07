import path from 'path';
import zlib from 'zlib';
import { AppError } from './errors.js';

interface AllowedFileRule {
  mimeTypes: string[];
  canonicalMime: string;
  contentCheck?: (buf: Buffer, ext: string) => void;
}

const ZIP_LOCAL_HEADER_SIG = 0x04034b50;
const ZIP_CENTRAL_DIR_SIG = 0x02014b50;
const ZIP_EOCD_SIG = 0x06054b50;
const ZIP64_EOCD_LOCATOR_SIG = 0x07064b50;
const ZIP64_EXTRA_FIELD_HEADER_ID = 0x0001;

const MAX_OOXML_ENTRIES = 500;
const MAX_OOXML_TOTAL_UNCOMPRESSED_BYTES = 25 * 1024 * 1024; // 25 MB total actual decompressed cap
const MAX_OOXML_SINGLE_ENTRY_BYTES = 15 * 1024 * 1024; // 15 MB per-entry cap
const MAX_OOXML_COMPRESSION_RATIO = 100;
const RATIO_CHECK_MIN_UNCOMPRESSED_BYTES = 256 * 1024; // 256 KB minimum before ratio check
const MAX_CONTENT_TYPES_BYTES = 512 * 1024; // 512 KB cap for [Content_Types].xml
const MAX_OOXML_MAIN_XML_BYTES = 8 * 1024 * 1024; // 8 MB cap for word/document.xml or xl/workbook.xml
const MAX_XML_NESTING_DEPTH = 256;

const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

function validateUtf8TextBuffer(buf: Buffer, ext: string): string {
  for (let i = 0; i < buf.length; i++) {
    const byte = buf[i];
    // Reject null bytes and non-whitespace ASCII control bytes (binary payloads)
    if (
      byte === 0x00 ||
      (byte >= 0x01 && byte <= 0x08) ||
      byte === 0x0b ||
      byte === 0x0c ||
      (byte >= 0x0e && byte <= 0x1f) ||
      byte === 0x7f
    ) {
      throw new AppError(
        400,
        'INVALID_TEXT_CONTENT',
        `File contents for ${ext} contain null bytes or binary control characters.`
      );
    }
  }

  try {
    return utf8Decoder.decode(buf);
  } catch {
    throw new AppError(
      400,
      'INVALID_UTF8_ENCODING',
      `File contents for ${ext} must be valid UTF-8 text.`
    );
  }
}

function validateJsonBuffer(buf: Buffer, ext: string): void {
  const text = validateUtf8TextBuffer(buf, ext);
  try {
    JSON.parse(text);
  } catch {
    throw new AppError(
      400,
      'INVALID_JSON_CONTENT',
      'Uploaded .json file does not contain valid JSON syntax.'
    );
  }
}

function hasZip64ExtraField(buf: Buffer, start: number, length: number): boolean {
  let offset = start;
  const end = start + length;
  while (offset + 4 <= end) {
    const headerId = buf.readUInt16LE(offset);
    const dataSize = buf.readUInt16LE(offset + 2);
    if (headerId === ZIP64_EXTRA_FIELD_HEADER_ID) {
      return true;
    }
    offset += 4 + dataSize;
    if (offset > end) {
      // Malformed extra field bounds
      return true;
    }
  }
  return false;
}

interface ParsedZipEntry {
  name: string;
  lowerName: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  dataStart: number;
  dataEnd: number;
}

function parseZipEntriesBounded(buf: Buffer): ParsedZipEntry[] {
  if (buf.length < 22 || buf.readUInt32LE(0) !== ZIP_LOCAL_HEADER_SIG) {
    throw new AppError(
      400,
      'INVALID_ARCHIVE_STRUCTURE',
      'Uploaded Office document is not a valid ZIP/OOXML archive.'
    );
  }

  // Locate End of Central Directory (EOCD) scanning backwards within spec limit (22 + 65535)
  const minEocdOffset = Math.max(0, buf.length - (22 + 65535));
  let eocdOffset = -1;
  for (let pos = buf.length - 22; pos >= minEocdOffset; pos--) {
    if (buf.readUInt32LE(pos) === ZIP_EOCD_SIG) {
      const commentLen = buf.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === buf.length) {
        eocdOffset = pos;
        break;
      }
    }
  }

  if (eocdOffset === -1) {
    throw new AppError(
      400,
      'INVALID_ARCHIVE_STRUCTURE',
      'Uploaded Office document has a malformed or missing ZIP central directory.'
    );
  }

  // Reject ZIP64 EOCD Locator immediately preceding EOCD
  if (eocdOffset >= 20 && buf.readUInt32LE(eocdOffset - 20) === ZIP64_EOCD_LOCATOR_SIG) {
    throw new AppError(
      400,
      'ARCHIVE_LIMIT_EXCEEDED',
      'ZIP64 archives are not permitted.'
    );
  }

  const diskNumber = buf.readUInt16LE(eocdOffset + 4);
  const cdDiskNumber = buf.readUInt16LE(eocdOffset + 6);
  const entriesOnDisk = buf.readUInt16LE(eocdOffset + 8);
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  // Reject ZIP64 sentinels before multi-disk checks so 0xffff sentinels are classified accurately
  if (
    diskNumber === 0xffff ||
    cdDiskNumber === 0xffff ||
    entriesOnDisk === 0xffff ||
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new AppError(
      400,
      'ARCHIVE_LIMIT_EXCEEDED',
      'ZIP64 archives are not permitted.'
    );
  }

  if (diskNumber !== 0 || cdDiskNumber !== 0 || entriesOnDisk !== totalEntries) {
    throw new AppError(
      400,
      'INVALID_ARCHIVE_STRUCTURE',
      'Multi-disk ZIP archives are not permitted.'
    );
  }

  if (totalEntries === 0) {
    throw new AppError(
      400,
      'INVALID_ARCHIVE_STRUCTURE',
      'Uploaded archive contains no entries.'
    );
  }

  if (totalEntries > MAX_OOXML_ENTRIES) {
    throw new AppError(
      400,
      'ARCHIVE_LIMIT_EXCEEDED',
      `Archive exceeds maximum allowed entry count (${MAX_OOXML_ENTRIES}).`
    );
  }

  if (cdOffset + cdSize > eocdOffset) {
    throw new AppError(
      400,
      'INVALID_ARCHIVE_STRUCTURE',
      'ZIP central directory bounds are invalid or truncated.'
    );
  }

  const entries: ParsedZipEntry[] = [];
  const seenLowerNames = new Set<string>();
  const dataRanges: Array<{ start: number; end: number }> = [];

  let cursor = cdOffset;
  let totalDeclaredUncompressed = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > cdOffset + cdSize) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Truncated ZIP central directory header.'
      );
    }

    if (buf.readUInt32LE(cursor) !== ZIP_CENTRAL_DIR_SIG) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Invalid ZIP central directory entry signature.'
      );
    }

    const gpFlags = buf.readUInt16LE(cursor + 8);
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const diskStart = buf.readUInt16LE(cursor + 34);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);

    const headerEnd = cursor + 46 + nameLen + extraLen + commentLen;
    if (headerEnd > cdOffset + cdSize) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'ZIP entry metadata exceeds central directory bounds.'
      );
    }

    if (diskStart !== 0) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Multi-disk ZIP archives are not permitted.'
      );
    }

    if ((gpFlags & 0x0001) !== 0) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Encrypted ZIP entries are not permitted in OOXML uploads.'
      );
    }

    if (compressionMethod !== 0 && compressionMethod !== 8) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Unsupported compression method inside OOXML archive.'
      );
    }

    if (
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff ||
      hasZip64ExtraField(buf, cursor + 46 + nameLen, extraLen)
    ) {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'ZIP64 oversized entries are not permitted.'
      );
    }

    if (compressionMethod === 0 && compressedSize !== uncompressedSize) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Stored ZIP entry has inconsistent compressed and uncompressed sizes.'
      );
    }

    if (uncompressedSize > MAX_OOXML_SINGLE_ENTRY_BYTES) {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'Archive entry uncompressed size exceeds maximum security limit.'
      );
    }

    totalDeclaredUncompressed += uncompressedSize;
    if (totalDeclaredUncompressed > MAX_OOXML_TOTAL_UNCOMPRESSED_BYTES) {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'Archive uncompressed size exceeds maximum security limit.'
      );
    }

    if (
      uncompressedSize >= RATIO_CHECK_MIN_UNCOMPRESSED_BYTES &&
      (compressedSize === 0 || uncompressedSize / compressedSize > MAX_OOXML_COMPRESSION_RATIO)
    ) {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'Archive compression ratio exceeds maximum security threshold.'
      );
    }

    const nameBytes = buf.subarray(cursor + 46, cursor + 46 + nameLen);
    let entryName: string;
    try {
      entryName = utf8Decoder.decode(nameBytes);
    } catch {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Archive contains an entry name with invalid UTF-8 encoding.'
      );
    }

    const segments = entryName.split('/');
    if (
      entryName.length === 0 ||
      entryName.includes('\0') ||
      entryName.includes('\\') ||
      entryName.startsWith('/') ||
      segments.includes('..') ||
      segments.includes('.')
    ) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Archive contains prohibited path traversal entry names.'
      );
    }

    // Reject duplicate entry names (including case-insensitive duplicates to prevent parser differentials)
    const lowerName = entryName.toLowerCase();
    if (seenLowerNames.has(lowerName)) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Archive contains duplicate ZIP entry names.'
      );
    }
    seenLowerNames.add(lowerName);

    // Cross-check Local File Header bounds, signature, filename, compression method, and data range
    if (
      localHeaderOffset + 30 > cdOffset ||
      buf.readUInt32LE(localHeaderOffset) !== ZIP_LOCAL_HEADER_SIG
    ) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'ZIP local file header reference is invalid.'
      );
    }

    const lfhFlags = buf.readUInt16LE(localHeaderOffset + 6);
    const lfhMethod = buf.readUInt16LE(localHeaderOffset + 8);
    const lfhCompressedSize = buf.readUInt32LE(localHeaderOffset + 18);
    const lfhUncompressedSize = buf.readUInt32LE(localHeaderOffset + 22);
    const lfhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lfhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);

    if (lfhMethod !== compressionMethod || lfhNameLen !== nameLen) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'ZIP local file header does not match central directory metadata.'
      );
    }

    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + compressedSize;

    if (dataStart > cdOffset || dataEnd > cdOffset) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'ZIP entry payload bounds exceed archive central directory offset.'
      );
    }

    if (hasZip64ExtraField(buf, localHeaderOffset + 30 + lfhNameLen, lfhExtraLen)) {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'ZIP64 local header entries are not permitted.'
      );
    }

    const lfhNameBytes = buf.subarray(localHeaderOffset + 30, localHeaderOffset + 30 + lfhNameLen);
    if (!lfhNameBytes.equals(nameBytes)) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'ZIP local file header filename does not match central directory.'
      );
    }

    // When bit 3 (data descriptor) is not set, local header sizes must match central directory sizes
    if (
      (lfhFlags & 0x0008) === 0 &&
      (lfhCompressedSize !== compressedSize || lfhUncompressedSize !== uncompressedSize)
    ) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'ZIP local header sizes do not match central directory metadata.'
      );
    }

    dataRanges.push({ start: localHeaderOffset, end: dataEnd });

    entries.push({
      name: entryName,
      lowerName,
      compressionMethod,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      dataStart,
      dataEnd,
    });

    cursor = headerEnd;
  }

  // Reject any overlapping local-file header/data ranges (overlap ZIP bomb protection)
  dataRanges.sort((a, b) => a.start - b.start);
  for (let i = 1; i < dataRanges.length; i++) {
    if (dataRanges[i].start < dataRanges[i - 1].end) {
      throw new AppError(
        400,
        'INVALID_ARCHIVE_STRUCTURE',
        'Archive contains overlapping ZIP entry data ranges.'
      );
    }
  }

  return entries;
}

/**
 * Safely inflates a single ZIP entry using strict maxOutputLength bounds so spoofed Central
 * Directory headers cannot trigger unbounded decompression or memory exhaustion.
 */
function inflateZipEntryBounded(
  buf: Buffer,
  entry: ParsedZipEntry,
  maxBytes: number
): Buffer {
  if (entry.uncompressedSize > maxBytes) {
    throw new AppError(
      400,
      'ARCHIVE_LIMIT_EXCEEDED',
      'Archive entry exceeds maximum permitted decompressed size.'
    );
  }

  const rawSlice = buf.subarray(entry.dataStart, entry.dataEnd);

  if (entry.compressionMethod === 0) {
    if (rawSlice.length > maxBytes) {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'Archive entry exceeds maximum permitted size.'
      );
    }
    return rawSlice;
  }

  // Bound inflation to the smaller of the allowed cap and declared uncompressedSize
  // so a spoofed header declaring a small size on a huge deflate stream aborts immediately.
  const hardLimit = Math.min(maxBytes, entry.uncompressedSize);
  let output: Buffer;
  try {
    output = zlib.inflateRawSync(rawSlice, { maxOutputLength: hardLimit });
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ERR_BUFFER_TOO_LARGE') {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'Actual decompressed entry size exceeds archive security limit or declared header size.'
      );
    }
    throw new AppError(
      400,
      'INVALID_ARCHIVE_STRUCTURE',
      'Failed to decompress OOXML archive entry safely.'
    );
  }

  if (output.length !== entry.uncompressedSize) {
    throw new AppError(
      400,
      'INVALID_ARCHIVE_STRUCTURE',
      'Actual decompressed entry size does not match ZIP header metadata.'
    );
  }

  if (
    output.length >= RATIO_CHECK_MIN_UNCOMPRESSED_BYTES &&
    (entry.compressedSize === 0 || output.length / entry.compressedSize > MAX_OOXML_COMPRESSION_RATIO)
  ) {
    throw new AppError(
      400,
      'ARCHIVE_LIMIT_EXCEEDED',
      'Actual archive compression ratio exceeds maximum security threshold.'
    );
  }

  return output;
}

const XML_NAME_START_RE = /^[A-Za-z_:]$/;
const XML_NAME_CHAR_RE = /^[A-Za-z0-9_.:-]$/;

/**
 * Linear-time (non-ReDoS) XML well-formedness & root-element validator for OOXML XML parts.
 * Blocks DTD/ENTITY declarations (XXE / Billion Laughs) and validates balanced tags and root element.
 */
function validateOoxmlXmlStructure(
  xmlText: string,
  expectedRootLocalName: string,
  contextLabel: string
): void {
  const xml = xmlText.startsWith('\uFEFF') ? xmlText.slice(1) : xmlText;
  const upperSample = xml.toUpperCase();

  if (upperSample.includes('<!DOCTYPE') || upperSample.includes('<!ENTITY')) {
    throw new AppError(
      400,
      'INVALID_OFFICE_DOCUMENT',
      `OOXML part ${contextLabel} contains prohibited DTD or ENTITY declarations.`
    );
  }

  const len = xml.length;
  let pos = 0;
  const tagStack: string[] = [];
  let rootElementName: string | null = null;
  let rootClosed = false;

  function fail(detail: string): never {
    throw new AppError(
      400,
      'INVALID_OFFICE_DOCUMENT',
      `OOXML part ${contextLabel} does not contain valid XML structure (${detail}).`
    );
  }

  while (pos < len) {
    const ch = xml[pos];
    if (ch !== '<') {
      if (tagStack.length === 0 && !/\s/.test(ch)) {
        fail('unexpected character data outside root element');
      }
      pos++;
      continue;
    }

    // Comment: <!-- ... -->
    if (xml.startsWith('<!--', pos)) {
      const endComment = xml.indexOf('-->', pos + 4);
      if (endComment === -1) fail('unterminated comment');
      pos = endComment + 3;
      continue;
    }

    // CDATA: <![CDATA[ ... ]]>
    if (xml.startsWith('<![CDATA[', pos)) {
      if (tagStack.length === 0) fail('CDATA outside root element');
      const endCdata = xml.indexOf(']]>', pos + 9);
      if (endCdata === -1) fail('unterminated CDATA section');
      pos = endCdata + 3;
      continue;
    }

    // Processing instruction / XML declaration: <? ... ?>
    if (xml.startsWith('<?', pos)) {
      const endPi = xml.indexOf('?>', pos + 2);
      if (endPi === -1) fail('unterminated processing instruction');
      pos = endPi + 2;
      continue;
    }

    // Closing tag: </name>
    if (xml.startsWith('</', pos)) {
      pos += 2;
      const nameStart = pos;
      if (pos >= len || !XML_NAME_START_RE.test(xml[pos])) fail('invalid closing tag name');
      while (pos < len && XML_NAME_CHAR_RE.test(xml[pos])) pos++;
      const closeName = xml.slice(nameStart, pos);

      while (pos < len && /\s/.test(xml[pos])) pos++;
      if (pos >= len || xml[pos] !== '>') fail('malformed closing tag');
      pos++;

      const expectedOpen = tagStack.pop();
      if (expectedOpen !== closeName) {
        fail(`mismatched closing tag </${closeName}>`);
      }
      if (tagStack.length === 0) {
        rootClosed = true;
      }
      continue;
    }

    // Opening or self-closing tag: <name ...> or <name .../>
    if (rootClosed) {
      fail('multiple root elements detected');
    }

    pos += 1;
    const nameStart = pos;
    if (pos >= len || !XML_NAME_START_RE.test(xml[pos])) fail('invalid opening tag name');
    while (pos < len && XML_NAME_CHAR_RE.test(xml[pos])) pos++;
    const tagName = xml.slice(nameStart, pos);

    // Parse optional attributes safely
    let selfClosing = false;
    while (pos < len) {
      if (/\s/.test(xml[pos])) {
        pos++;
        continue;
      }
      if (xml[pos] === '>') {
        pos++;
        break;
      }
      if (xml[pos] === '/' && pos + 1 < len && xml[pos + 1] === '>') {
        selfClosing = true;
        pos += 2;
        break;
      }

      // Attribute name
      if (!XML_NAME_START_RE.test(xml[pos])) fail('invalid attribute name');
      while (pos < len && XML_NAME_CHAR_RE.test(xml[pos])) pos++;
      while (pos < len && /\s/.test(xml[pos])) pos++;
      if (pos >= len || xml[pos] !== '=') fail('expected "=" in attribute');
      pos++;
      while (pos < len && /\s/.test(xml[pos])) pos++;
      const quote = xml[pos];
      if (quote !== '"' && quote !== "'") fail('attribute value must be quoted');
      pos++;
      while (pos < len && xml[pos] !== quote) {
        if (xml[pos] === '<') fail('prohibited "<" inside attribute value');
        pos++;
      }
      if (pos >= len || xml[pos] !== quote) fail('unterminated attribute quote');
      pos++;
    }

    if (!rootElementName) {
      rootElementName = tagName;
    }

    if (!selfClosing) {
      tagStack.push(tagName);
      if (tagStack.length > MAX_XML_NESTING_DEPTH) {
        fail('XML nesting depth exceeds security limit');
      }
    } else if (tagStack.length === 0) {
      rootClosed = true;
    }
  }

  if (!rootElementName || tagStack.length !== 0) {
    fail('missing or unclosed root XML element');
  }

  const colonIdx = rootElementName.indexOf(':');
  const rootLocalName = colonIdx >= 0 ? rootElementName.slice(colonIdx + 1) : rootElementName;
  if (rootLocalName !== expectedRootLocalName) {
    fail(`unexpected root element <${rootElementName}>; expected <${expectedRootLocalName}>`);
  }
}

function validateOoxmlArchive(buf: Buffer, expectedType: 'docx' | 'xlsx'): void {
  const entries = parseZipEntriesBounded(buf);
  const entryMap = new Map<string, ParsedZipEntry>();
  const lowerEntryMap = new Map<string, ParsedZipEntry>();

  for (const entry of entries) {
    entryMap.set(entry.name, entry);
    lowerEntryMap.set(entry.lowerName, entry);

    // Case-insensitive detection of JAR manifests, Java signature files, and compiled classes
    if (
      entry.lowerName === 'meta-inf/manifest.mf' ||
      (entry.lowerName.startsWith('meta-inf/') && entry.lowerName.endsWith('.sf')) ||
      entry.lowerName.endsWith('.class')
    ) {
      throw new AppError(
        400,
        'INVALID_OFFICE_DOCUMENT',
        `Archive structure is not a valid .${expectedType} document.`
      );
    }
  }

  const contentTypesEntry = entryMap.get('[Content_Types].xml');
  if (!contentTypesEntry) {
    throw new AppError(
      400,
      'INVALID_OFFICE_DOCUMENT',
      `Uploaded .${expectedType} file is missing required [Content_Types].xml metadata.`
    );
  }

  const requiredMainPath = expectedType === 'docx' ? 'word/document.xml' : 'xl/workbook.xml';
  const forbiddenOtherPath = expectedType === 'docx' ? 'xl/workbook.xml' : 'word/document.xml';

  const mainXmlEntry = entryMap.get(requiredMainPath);
  if (!mainXmlEntry || lowerEntryMap.has(forbiddenOtherPath)) {
    throw new AppError(
      400,
      'INVALID_OFFICE_DOCUMENT',
      `Uploaded .${expectedType} file does not match ${expectedType.toUpperCase()} OOXML structure.`
    );
  }

  // Perform bounded actual decompression across entries to enforce strict real decompressed limits
  // and prevent spoofed Central Directory headers from smuggling ZIP bombs.
  let remainingTotalBudget = MAX_OOXML_TOTAL_UNCOMPRESSED_BYTES;
  let contentTypesXml = '';
  let mainXml = '';

  for (const entry of entries) {
    let entryCap = Math.min(remainingTotalBudget, MAX_OOXML_SINGLE_ENTRY_BYTES);
    if (entry === contentTypesEntry) {
      entryCap = Math.min(entryCap, MAX_CONTENT_TYPES_BYTES);
    } else if (entry === mainXmlEntry) {
      entryCap = Math.min(entryCap, MAX_OOXML_MAIN_XML_BYTES);
    }

    const inflated = inflateZipEntryBounded(buf, entry, entryCap);
    remainingTotalBudget -= inflated.length;
    if (remainingTotalBudget < 0) {
      throw new AppError(
        400,
        'ARCHIVE_LIMIT_EXCEEDED',
        'Total actual decompressed archive size exceeds security limit.'
      );
    }

    if (entry === contentTypesEntry) {
      contentTypesXml = validateUtf8TextBuffer(inflated, '[Content_Types].xml');
    } else if (entry === mainXmlEntry) {
      mainXml = validateUtf8TextBuffer(inflated, requiredMainPath);
    }
  }

  validateOoxmlXmlStructure(contentTypesXml, 'Types', '[Content_Types].xml');

  const expectedMarker = expectedType === 'docx' ? 'wordprocessingml' : 'spreadsheetml';
  if (!contentTypesXml.includes(expectedMarker)) {
    throw new AppError(
      400,
      'INVALID_OFFICE_DOCUMENT',
      `Uploaded .${expectedType} metadata does not declare a valid ${expectedType.toUpperCase()} content type.`
    );
  }

  const expectedMainRoot = expectedType === 'docx' ? 'document' : 'workbook';
  validateOoxmlXmlStructure(mainXml, expectedMainRoot, requiredMainPath);
}

function assertMagic(condition: boolean, ext: string): void {
  if (!condition) {
    throw new AppError(
      400,
      'FILE_SIGNATURE_MISMATCH',
      `File contents do not match the expected binary signature for ${ext}.`
    );
  }
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const ALLOWED_EXTENSIONS: Record<string, AllowedFileRule> = {
  '.pdf': {
    mimeTypes: ['application/pdf'],
    canonicalMime: 'application/pdf',
    contentCheck: (buf, ext) =>
      assertMagic(buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-', ext),
  },
  '.txt': {
    mimeTypes: ['text/plain'],
    canonicalMime: 'text/plain',
    contentCheck: (buf, ext) => {
      validateUtf8TextBuffer(buf, ext);
    },
  },
  '.md': {
    mimeTypes: ['text/markdown', 'text/plain', 'application/octet-stream'],
    canonicalMime: 'text/markdown',
    contentCheck: (buf, ext) => {
      validateUtf8TextBuffer(buf, ext);
    },
  },
  '.csv': {
    mimeTypes: ['text/csv', 'text/plain', 'application/vnd.ms-excel'],
    canonicalMime: 'text/csv',
    contentCheck: (buf, ext) => {
      validateUtf8TextBuffer(buf, ext);
    },
  },
  '.json': {
    mimeTypes: ['application/json', 'text/plain'],
    canonicalMime: 'application/json',
    contentCheck: (buf, ext) => {
      validateJsonBuffer(buf, ext);
    },
  },
  '.png': {
    mimeTypes: ['image/png'],
    canonicalMime: 'image/png',
    contentCheck: (buf, ext) =>
      assertMagic(buf.length >= 8 && buf.subarray(0, 8).equals(PNG_MAGIC), ext),
  },
  '.jpg': {
    mimeTypes: ['image/jpeg'],
    canonicalMime: 'image/jpeg',
    contentCheck: (buf, ext) =>
      assertMagic(buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff, ext),
  },
  '.jpeg': {
    mimeTypes: ['image/jpeg'],
    canonicalMime: 'image/jpeg',
    contentCheck: (buf, ext) =>
      assertMagic(buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff, ext),
  },
  '.webp': {
    mimeTypes: ['image/webp'],
    canonicalMime: 'image/webp',
    contentCheck: (buf, ext) =>
      assertMagic(
        buf.length >= 12 &&
          buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
          buf.subarray(8, 12).toString('ascii') === 'WEBP',
        ext
      ),
  },
  '.docx': {
    mimeTypes: ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
    canonicalMime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    contentCheck: (buf) => validateOoxmlArchive(buf, 'docx'),
  },
  '.xlsx': {
    mimeTypes: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
    canonicalMime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    contentCheck: (buf) => validateOoxmlArchive(buf, 'xlsx'),
  },
};

export const SUPPORTED_EXTENSIONS = Object.keys(ALLOWED_EXTENSIONS);

export function validateUploadedFile(
  originalName: string,
  mimeType: string,
  buffer: Buffer,
  maxSizeBytes: number
): { safeOriginalName: string; extension: string; canonicalMime: string } {
  if (!originalName || typeof originalName !== 'string') {
    throw new AppError(400, 'INVALID_FILENAME', 'A valid filename is required.');
  }

  // Strictly reject path traversal patterns and null bytes in original filenames
  if (
    originalName.includes('\0') ||
    originalName.includes('..') ||
    originalName.includes('/') ||
    originalName.includes('\\')
  ) {
    throw new AppError(
      400,
      'PATH_TRAVERSAL_REJECTED',
      'Filename contains prohibited path traversal characters.'
    );
  }

  const trimmedName = originalName.trim();
  if (trimmedName.length === 0 || trimmedName.length > 200) {
    throw new AppError(
      400,
      'INVALID_FILENAME_LENGTH',
      'Filename must be between 1 and 200 characters.'
    );
  }

  if (!buffer || buffer.length === 0) {
    throw new AppError(400, 'EMPTY_FILE', 'Uploaded file cannot be empty.');
  }

  if (buffer.length > maxSizeBytes) {
    throw new AppError(
      413,
      'FILE_TOO_LARGE',
      `File exceeds the maximum allowed size of ${Math.round(maxSizeBytes / (1024 * 1024))} MB.`
    );
  }

  const ext = path.extname(trimmedName).toLowerCase();
  const rule = ALLOWED_EXTENSIONS[ext];
  if (!rule) {
    throw new AppError(
      400,
      'UNSUPPORTED_FILE_TYPE',
      `File extension "${ext || 'none'}" is not permitted. Allowed types: ${SUPPORTED_EXTENSIONS.join(', ')}.`
    );
  }

  const normalizedMime = (mimeType || '').split(';')[0].trim().toLowerCase();
  if (!rule.mimeTypes.includes(normalizedMime)) {
    throw new AppError(
      400,
      'MIME_TYPE_MISMATCH',
      `MIME type "${normalizedMime || 'unknown'}" does not match allowed types for ${ext}.`
    );
  }

  if (rule.contentCheck) {
    rule.contentCheck(buffer, ext);
  }

  // Strip any ASCII control chars from display name
  const safeOriginalName = trimmedName.replace(/[\x00-\x1f\x7f]/g, '');

  return {
    safeOriginalName,
    extension: ext,
    canonicalMime: rule.canonicalMime,
  };
}

/**
 * Sanitizes a filename into an ASCII-safe header token, preventing CRLF, quote,
 * semicolon, backslash, and control-character injection.
 */
export function sanitizeContentDispositionFilename(filename: string): string {
  const sanitized = filename
    .replace(/[\x00-\x1f\x7f]/g, '_')
    .replace(/["\\;]/g, '_')
    .replace(/[^\x20-\x7e]/g, '_')
    .trim();
  return sanitized || 'document';
}

/**
 * Builds an RFC 6266 / RFC 5987 Content-Disposition header with an ASCII fallback
 * and UTF-8 percent-encoded filename* for safe Unicode filename support.
 */
export function buildContentDispositionHeader(
  disposition: 'inline' | 'attachment',
  filename: string
): string {
  const cleanUnicode = filename.replace(/[\x00-\x1f\x7f]/g, '_').trim() || 'document';
  const asciiFallback = sanitizeContentDispositionFilename(cleanUnicode);
  const rfc5987Encoded = encodeURIComponent(cleanUnicode).replace(
    /['()*!]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `${disposition}; filename="${asciiFallback}"; filename*=UTF-8''${rfc5987Encoded}`;
}
