export type BinaryKind = "elf" | "pe" | "unknown";

export interface BinaryKindInfo {
  kind: BinaryKind;
  label: string;
  detail: string;
}

const ELF_MAGIC = [0x7f, 0x45, 0x4c, 0x46];
const PE_SIGNATURE = [0x50, 0x45, 0x00, 0x00];

function readSlice(blob: Blob): Promise<Uint8Array> {
  if (typeof blob.arrayBuffer === "function") {
    return blob.arrayBuffer().then((buffer) => new Uint8Array(buffer));
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error || new Error("读取文件失败"));
    reader.onload = () => {
      const value = reader.result;
      if (value instanceof ArrayBuffer) resolve(new Uint8Array(value));
      else resolve(new Uint8Array());
    };
    reader.readAsArrayBuffer(blob);
  });
}

function startsWith(bytes: Uint8Array, magic: number[]): boolean {
  if (bytes.length < magic.length) return false;
  return magic.every((value, index) => bytes[index] === value);
}

function u32le(bytes: Uint8Array, offset: number): number {
  if (offset < 0 || offset + 4 > bytes.length) return -1;
  return (
    bytes[offset] |
    (bytes[offset + 1] << 8) |
    (bytes[offset + 2] << 16) |
    (bytes[offset + 3] << 24)
  ) >>> 0;
}

/** Detect ELF / PE from a File without reading the whole binary. */
export async function detectBinaryKind(file: Blob): Promise<BinaryKind> {
  try {
    const head = await readSlice(file.slice(0, 4096));
    if (startsWith(head, ELF_MAGIC)) return "elf";
    if (head.length >= 2 && head[0] === 0x4d && head[1] === 0x5a) {
      const peOffset = u32le(head, 0x3c);
      if (peOffset < 0) return "unknown";
      let signature: Uint8Array;
      if (peOffset + 4 <= head.length) {
        signature = head.slice(peOffset, peOffset + 4);
      } else {
        signature = await readSlice(file.slice(peOffset, peOffset + 4));
      }
      if (startsWith(signature, PE_SIGNATURE)) return "pe";
    }
  } catch {
    return "unknown";
  }
  return "unknown";
}

export function binaryKindInfo(kind: BinaryKind | undefined): BinaryKindInfo {
  if (kind === "elf") {
    return { kind, label: "ELF", detail: "ELF 可执行文件 / 共享库" };
  }
  if (kind === "pe") {
    return { kind, label: "PE / DLL", detail: "Windows PE / DLL 映像" };
  }
  return { kind: "unknown", label: "未知格式", detail: "未检测到 ELF / PE 魔数" };
}
