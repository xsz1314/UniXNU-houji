/** @file
  Print the previous XNU panic log from the device-tree panic region.

  The houji kernel mirrors every kprintf byte into the ADT panic region
  (/pram reg = 0xA7000000, 0x400000; /chosen embedded-panic-log-size = same)
  and the panic string itself is appended to the embedded panic header area.
  That text survives a reset, but the firmware has neither a storage driver nor
  a USB device stack, so the only read-back channel is the panel.

  The driver is an unconditional DXE driver: it arms a ReadyToBoot callback.
  If a panic line is present it prints the message plus a little context and
  parks the CPU so the text can be photographed; if the region holds no panic
  line (for example because Android's ramoops console overwrote it), it prints
  a short status and lets the boot continue so the payload can produce a fresh
  panic.  Diagnostic build only; it never writes memory or storage.
**/
#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/PrintLib.h>
#include <Guid/EventGroup.h>

#define HOUJI_PANIC_BASE      0xA7000000ULL
#define HOUJI_PANIC_BYTES     0x00400000U
#define HOUJI_LOOK_BACK       640U
#define HOUJI_LOOK_FORWARD    1792U
#define HOUJI_COLUMNS         78

STATIC CHAR16  mLine[HOUJI_COLUMNS + 4];
STATIC UINTN   mColumn;
STATIC BOOLEAN mDone;

STATIC
VOID
FlushLine (
  VOID
  )
{
  if (mColumn == 0) {
    return;
  }

  mLine[mColumn++] = L'\r';
  mLine[mColumn++] = L'\n';
  mLine[mColumn]   = L'\0';
  gST->ConOut->OutputString (gST->ConOut, mLine);
  mColumn = 0;
}

STATIC
VOID
PutByte (
  IN CHAR8  Byte
  )
{
  if (Byte == '\r') {
    return;
  }

  if (Byte == '\n') {
    FlushLine ();
    return;
  }

  if (mColumn >= HOUJI_COLUMNS) {
    FlushLine ();
  }

  mLine[mColumn++] = (Byte >= 0x20 && Byte < 0x7F) ? (CHAR16)Byte : L'.';
}

STATIC
INTN
FindLast (
  IN CONST UINT8  *Base,
  IN UINTN        Size,
  IN CONST CHAR8  *Needle,
  IN UINTN        NeedleLength
  )
{
  INTN  Index;

  if (Size < NeedleLength) {
    return -1;
  }

  for (Index = (INTN)(Size - NeedleLength); Index >= 0; Index--) {
    if (CompareMem (Base + Index, Needle, NeedleLength) == 0) {
      return Index;
    }
  }

  return -1;
}

STATIC
UINTN
CountOccurrences (
  IN CONST UINT8  *Base,
  IN UINTN        Size,
  IN CONST CHAR8  *Needle,
  IN UINTN        NeedleLength
  )
{
  UINTN  Count;
  UINTN  Index;

  Count = 0;
  if (Size < NeedleLength) {
    return 0;
  }

  for (Index = 0; Index + NeedleLength <= Size; Index++) {
    if (CompareMem (Base + Index, Needle, NeedleLength) == 0) {
      Count++;
      Index += NeedleLength - 1;
    }
  }

  return Count;
}

STATIC
VOID
PrintContext (
  IN CONST UINT8  *Base,
  IN UINTN        Offset
  )
{
  UINTN  Start;
  UINTN  End;
  UINTN  Index;

  if (Offset < HOUJI_PANIC_BYTES) {
    gST->ConOut->OutputString (gST->ConOut, L"panic line:\r\n");
    for (Index = Offset; Index < HOUJI_PANIC_BYTES && Index < Offset + 360 && Base[Index] != '\n'; Index++) {
      PutByte (Base[Index]);
    }

    FlushLine ();
    gST->ConOut->OutputString (gST->ConOut, L"\r\ncontext:\r\n");
  }

  Start = (Offset > HOUJI_LOOK_BACK) ? Offset - HOUJI_LOOK_BACK : 0;
  while (Start < Offset && Base[Start] != '\n') {
    Start++;
  }

  if (Start < Offset) {
    Start++;
  }

  End = Offset + HOUJI_LOOK_FORWARD;
  if (End > HOUJI_PANIC_BYTES) {
    End = HOUJI_PANIC_BYTES;
  }

  for (Index = Start; Index < End; Index++) {
    PutByte (Base[Index]);
  }

  FlushLine ();
}

STATIC
BOOLEAN
Report (
  VOID
  )
{
  CONST UINT8  *Base = (CONST UINT8 *)(UINTN)HOUJI_PANIC_BASE;
  CHAR16       Header[200];
  INTN         Offset;

  gST->ConOut->EnableCursor (gST->ConOut, FALSE);
  gST->ConOut->SetAttribute (gST->ConOut, EFI_WHITE | EFI_BACKGROUND_BLACK);
  UnicodeSPrint (
    Header,
    sizeof (Header),
    L"\r\nHOUJI PANIC PEEK  base 0x%08lx  size 0x%08lx\r\n\r\n",
    (UINT64)HOUJI_PANIC_BASE,
    (UINT64)HOUJI_PANIC_BYTES
    );
  gST->ConOut->OutputString (gST->ConOut, Header);

  Offset = FindLast (Base, HOUJI_PANIC_BYTES, "panic(cpu", 9);
  if (Offset < 0) {
    Offset = FindLast (Base, HOUJI_PANIC_BYTES, "panic(", 6);
  }

  if (Offset < 0) {
    UnicodeSPrint (
      Header,
      sizeof (Header),
      L"no panic line in the panic region\r\nfirst 16 bytes: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\r\n"
      L"markers: HOUJI=%lu Darwin=%lu Apple=%lu panic(=%lu\r\n",
      (UINTN)Base[0], (UINTN)Base[1], (UINTN)Base[2], (UINTN)Base[3],
      (UINTN)Base[4], (UINTN)Base[5], (UINTN)Base[6], (UINTN)Base[7],
      (UINTN)Base[8], (UINTN)Base[9], (UINTN)Base[10], (UINTN)Base[11],
      (UINTN)Base[12], (UINTN)Base[13], (UINTN)Base[14], (UINTN)Base[15],      (UINT64)CountOccurrences (Base, HOUJI_PANIC_BYTES, "HOUJI", 5),
      (UINT64)CountOccurrences (Base, HOUJI_PANIC_BYTES, "Darwin", 6),
      (UINT64)CountOccurrences (Base, HOUJI_PANIC_BYTES, "Apple", 5),
      (UINT64)CountOccurrences (Base, HOUJI_PANIC_BYTES, "panic(", 6)
      );
    gST->ConOut->OutputString (gST->ConOut, Header);
    return FALSE;
  }

  UnicodeSPrint (Header, sizeof (Header), L"found panic(cpu at offset +0x%lx\r\n\r\n", (UINT64)Offset);
  gST->ConOut->OutputString (gST->ConOut, Header);
  PrintContext (Base, (UINTN)Offset);
  return TRUE;
}

STATIC
VOID
EFIAPI
OnReadyToBoot (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  if (mDone) {
    return;
  }

  mDone = TRUE;
  if (Report ()) {
    gST->ConOut->OutputString (
                    gST->ConOut,
                    L"\r\n--- end of HOUJI PANIC PEEK; hold power+volume-down to reboot ---\r\n"
                    );
    gBS->Stall (2000000);
    CpuDeadLoop ();
  }
}

EFI_STATUS
EFIAPI
HoujiPanicPeekEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_EVENT   Event;
  EFI_STATUS  Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  OnReadyToBoot,
                  NULL,
                  &gEfiEventReadyToBootGuid,
                  &Event
                  );
  return Status;
}
