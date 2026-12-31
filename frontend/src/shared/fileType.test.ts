import { describe, expect, it } from "vitest";
import { binaryKindInfo, detectBinaryKind } from "./fileType";

function peBytes(): Uint8Array {
  const bytes = new Uint8Array(0x200);
  bytes[0] = 0x4d;
  bytes[1] = 0x5a;
  const peOffset = 0x40;
  bytes[0x3c] = peOffset;
  bytes[peOffset] = 0x50;
  bytes[peOffset + 1] = 0x45;
  bytes[peOffset + 2] = 0;
  bytes[peOffset + 3] = 0;
  return bytes;
}

describe("detectBinaryKind", () => {
  it("detects ELF magic", async () => {
    const file = new File([new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01])], "lib.so");
    await expect(detectBinaryKind(file)).resolves.toBe("elf");
  });

  it("detects PE signature after e_lfanew", async () => {
    const file = new File([peBytes()], "demo.dll");
    await expect(detectBinaryKind(file)).resolves.toBe("pe");
  });

  it("recognises an MZ header without a PE signature as unknown", async () => {
    const bytes = new Uint8Array(0x80);
    bytes[0] = 0x4d;
    bytes[1] = 0x5a;
    bytes[0x3c] = 0x40;
    const file = new File([bytes], "dos.exe");
    await expect(detectBinaryKind(file)).resolves.toBe("unknown");
  });

  it("returns unknown for plain text", async () => {
    const file = new File(["hello"], "notes.txt");
    await expect(detectBinaryKind(file)).resolves.toBe("unknown");
  });

  it("reads the PE signature when e_lfanew is beyond the header slice", async () => {
    const bytes = new Uint8Array(0x1200);
    bytes[0] = 0x4d;
    bytes[1] = 0x5a;
    const offset = 0x1100;
    bytes[0x3c] = 0x00;
    bytes[0x3d] = 0x11;
    bytes[offset] = 0x50;
    bytes[offset + 1] = 0x45;
    bytes[offset + 2] = 0;
    bytes[offset + 3] = 0;
    const file = new File([bytes], "large.dll");
    await expect(detectBinaryKind(file)).resolves.toBe("pe");
  });
});

describe("binaryKindInfo", () => {
  it("returns readable labels", () => {
    expect(binaryKindInfo("elf").label).toBe("ELF");
    expect(binaryKindInfo("pe").label).toBe("PE / DLL");
    expect(binaryKindInfo(undefined).label).toBe("未知格式");
  });
});
