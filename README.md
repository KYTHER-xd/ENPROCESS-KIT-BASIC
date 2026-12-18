# ENPROCESS-KIT-BASIC
                              ENPROCESS KIT
                          [ </> BY GHOST x KYTHER-xd ]

Windows Internals | Kernel Memory Access | EPROCESS Manipulation

                                OVERVIEW

Enprocess Kit is a C++ Windows internals tool that manipulates process
protection and process visibility at the kernel level.

It uses the RTCore64 kernel memory primitive to locate a target process's
EPROCESS structure and modify two things:

  - PPL 0x71 protection on the process
  - ActiveProcessLinks unlink to hide the process from enumeration

                              HOW IT WORKS
    

The tool follows these stages:

  1. Driver Access
     Opens the RTCore64 device and initializes kernel read/write primitives.

  2. Offset Derivation
     Loads ntoskrnl.exe on disk to derive the process-related offsets:
     PsInitialSystemProcess, UniqueProcessId, ActiveProcessLinks, and the
     three PPL fields (Protection, SignatureLevel, SectionSignatureLevel).

  3. EPROCESS Resolution
     Walks ActiveProcessLinks from PsInitialSystemProcess to locate the
     target process's EPROCESS by PID.

  4. PPL Setting
     Writes 0x71 to Protection, SignatureLevel, and SectionSignatureLevel
     on the target EPROCESS.

  5. Process Hiding
     Unlinks the target's ActiveProcessLinks from the doubly linked list
     that spans all processes.


                            INTERNAL STRUCTURES

  Structure                   Purpose
  --------------------------  -------------------------------------------------
  EPROCESS                    Kernel process object
  LIST_ENTRY                  Doubly linked list (ActiveProcessLinks)
  RTC_MEMORY_READ             RTCore64 IOCTL input/output buffer
  RTC_MEMORY_WRITE            RTCore64 IOCTL input/output buffer


                              WINDOWS APIS

  CreateFileW
  DeviceIoControl
  EnumDeviceDrivers
  LoadLibraryExA
  GetProcAddress
  CreateToolhelp32Snapshot
  Process32FirstW
  Process32NextW
  CloseHandle

                            EPROCESS FIELDS

  Field                    Offset (24H2)  Purpose
  -----------------------  -------------  -------------------------------------
  UniqueProcessId          0x440          Process ID
  ActiveProcessLinks       0x448          Process list links (Flink/Blink)
  Protection               0x6B6          PPL byte 1
  SignatureLevel           0x6B7          PPL byte 2
  SectionSignatureLevel    0x6B8          PPL byte 3


                                WHAT IT DOES

  - Opens the RTCore64 kernel memory primitive
  - Derives kernel offsets from ntoskrnl.exe
  - Locates any process's EPROCESS by PID
  - Sets PPL 0x71 on the target process
  - Unlinks the target process from ActiveProcessLinks
  - Displays current PPL and link state on demand


                          IMPORTANT TECHNICAL NOTE


Setting PPL 0x71 blocks admin-level handle access to the target process.
Unlinking ActiveProcessLinks removes the process from user-mode process
enumeration.

Neither operation unloads the process or ends its threads. Other
enumeration mechanisms (PspCidTable, direct OpenProcess by PID) may still
identify it.

The implementation depends on internal Windows structures whose layouts can
vary across Windows versions.


                              TECHNOLOGIES

  - C++
  - Windows API
  - Native Windows API
  - EPROCESS / ActiveProcessLinks Internals
  - Kernel Memory Access via RTCore64
  - Cross-Process Structure Manipulation

                        [ </> BY GHOST CORP ]
