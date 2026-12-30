#!/usr/bin/env python3
"""Check in-place reads of EncryptedIoQueue without loading a driver.

Run on a system with pthreads:
    python3 Tests/test_windows_inplace_read.py [--build-dir PATH]

The harness compiles the production code of in-place reads, of the tracking of
pending writes and of the completion of queued requests with stubs of kernel
primitives, of the host device and of the threads of the queue. The host device,
the decryption and the work items can be held, so the deterministic checks verify
which reads may be performed in place, how they are completed and that erasing
the keys waits for them. The random check verifies that each read returns the
data that was queued for writing before it.
Each deliberate defect in MUTATIONS must make the harness fail.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from test_windows_kdf_completion import ROOT, block

MUTATIONS = {
    "read ignores an overlapping pending write":
        ("\t\t\tpending = TRUE;\n", "\n"),
    "read ignores the end of a pending write":
        ("writeOffset, writeOffset + writeLength - 1))", "writeOffset, writeOffset))"),
    "pending write ignores the end of the read":
        ("RegionsOverlap (offset, offset + length - 1, writeOffset,", "RegionsOverlap (offset, offset, writeOffset,"),
    "write next to the read is treated as overlapping":
        ("RegionsOverlap (offset, offset + length - 1, writeOffset,", "RegionsOverlap (offset, offset + length, writeOffset,"),
    "long list of pending writes is examined":
        ("\tif (count > VC_INPLACE_READ_MAX_PENDING_WRITES)\n\t\treturn TRUE;\n", ""),
    "queued write is not recorded":
        ("\tIoMarkIrpPending (irp);\n\tAddPendingRequest (queue, irp);\n", "\tIoMarkIrpPending (irp);\n"),
    "completed write remains pending":
        ("\tRemovePendingRequest (item->Queue, item->OriginalIrp);\n", ""),
    "queued read is not counted":
        ("\tif (function == IRP_MJ_READ)\n\t{\n\t\tInterlockedIncrement (&queue->PendingReadCount);\n",
         "\tif (function == IRP_MJ_READ)\n\t{\n"),
    "completed queued read remains counted":
        ("\tif (function == IRP_MJ_READ)\n\t{\n\t\tInterlockedDecrement (&queue->PendingReadCount);\n",
         "\tif (function == IRP_MJ_READ)\n\t{\n"),
    "in-place read is not counted":
        ("\tInterlockedIncrement (&queue->OutstandingIoCount);\n\tInterlockedIncrement (&queue->PendingReadCount);\n\n\tIoMarkIrpPending",
         "\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tIoMarkIrpPending"),
    "in-place read does not hold the outstanding IO count":
        ("\tInterlockedIncrement (&queue->OutstandingIoCount);\n\tInterlockedIncrement (&queue->PendingReadCount);\n\n\tIoMarkIrpPending",
         "\tInterlockedIncrement (&queue->PendingReadCount);\n\n\tIoMarkIrpPending"),
    "completed in-place read remains counted":
        ("\tInterlockedDecrement (&queue->PendingReadCount);\n\n\tif (!NT_SUCCESS (KeWaitForSingleObject",
         "\tif (!NT_SUCCESS (KeWaitForSingleObject"),
    "sequential read is queued while another read is pending":
        ("\t\t&& idle\n", ""),
    "sequential read is queued although another read was pending before it":
        ("\t\t&& wasIdle\n", ""),
    "state of the previous read is not recorded":
        ("\twasIdle = InterlockedExchange (&queue->InPlaceReadWasIdle, idle);\n", "\twasIdle = queue->InPlaceReadWasIdle;\n"),
    "sequential read of medium length is performed in place":
        ("if (InterlockedExchange64 (&queue->InPlaceReadNextOffset, (LONGLONG) endOffset) == offset\n", "if (FALSE\n"),
    "every read of medium length is queued":
        ("if (InterlockedExchange64 (&queue->InPlaceReadNextOffset, (LONGLONG) endOffset) == offset\n", "if (TRUE\n"),
    "sequential paging read is queued":
        ("\t\t&& !(irp->Flags & IRP_PAGING_IO)\n", ""),
    "short sequential read is queued":
        ("\t\t&& length >= VC_INPLACE_READ_SEQUENTIAL_MIN_LENGTH\n", ""),
    "long sequential read is queued":
        ("\t\t&& length <= VC_INPLACE_READ_SEQUENTIAL_MAX_LENGTH)\n", "\t\t)\n"),
    "host offset omits the data area offset":
        ("Read.ByteOffset.QuadPart = (LONGLONG) hostOffset;", "Read.ByteOffset.QuadPart = offset;"),
    "data unit omits the data area offset":
        ("ByteOffset.QuadPart + queue->InPlaceReadDataOffset) / ENCRYPTION_DATA_UNIT_SIZE;",
         "ByteOffset.QuadPart) / ENCRYPTION_DATA_UNIT_SIZE;"),
    "host device receives the stack location flags of the volume":
        ("\tnextIrpSp->Flags = 0;\n", ""),
    "host device receives the file object of the volume":
        ("\tnextIrpSp->FileObject = queue->InPlaceReadFileObject;\n", ""),
    "short read is passed to the encryption thread pool":
        ("if (length <= VC_INPLACE_READ_MAX_UNSPLIT_LENGTH)", "if (FALSE)"),
    "long read is decrypted by the completion thread alone":
        ("if (length <= VC_INPLACE_READ_MAX_UNSPLIT_LENGTH)", "if (TRUE)"),
    "failed host read is decrypted":
        ("\tif (!NT_SUCCESS (status))\n\t{\n\t\t// A disk records", "\tif (FALSE)\n\t{\n\t\t// A disk records"),
    "host device remains recorded in the thread of the caller":
        ("\t\t\tIoSetDeviceToVerify (irp->Tail.Overlay.Thread, NULL);\n", "\t\t\t;\n"),
    "IRP without a thread is not expected":
        ("if (IoIsErrorUserInduced (status) && irp->Tail.Overlay.Thread)", "if (IoIsErrorUserInduced (status))"),
    "completion thread does not return to the queued requests":
        ("\t\tif (++count == VC_INPLACE_READ_MAX_BATCH)\n", "\t\tif (FALSE)\n"),
    "completion thread is not woken for the next batch":
        ("\t\t\tKeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);\n\t\t\tbreak;\n", "\t\t\tbreak;\n"),
    "incomplete host read succeeds":
        ("\tif (irp->IoStatus.Information != length)\n\t\treturn STATUS_END_OF_FILE;\n", ""),
    "failed read reports transferred data":
        ("ULONG_PTR information = NT_SUCCESS (status) ? IoGetCurrentIrpStackLocation (irp)->Parameters.Read.Length : 0;",
         "ULONG_PTR information = IoGetCurrentIrpStackLocation (irp)->Parameters.Read.Length;"),
    "data is decrypted without protection of the keys":
        ("if (!ExAcquireRundownProtection (&queue->InPlaceReadKeyRundown))", "if (FALSE)"),
    "erasing the keys does not wait for reads":
        ("\tExWaitForRundownProtectionRelease (&queue->InPlaceReadKeyRundown);\n", ""),
    "read is completed by the completion thread":
        ("if (!NT_SUCCESS (KeWaitForSingleObject (&queue->WorkItemSemaphore, Executive, KernelMode, FALSE, NULL)))\n\t{\n\t\t// As in",
         "if (TRUE)\n\t{\n\t\t// As in"),
    "IRP is accessed after its completion":
        ("\tTCCompleteDiskIrp (irp, workItem->Status, information);\n\tOnInPlaceReadCompleted (queue, irp, information);",
         "\tTCCompleteDiskIrp (irp, workItem->Status, information);\n\tOnInPlaceReadCompleted (queue, irp, irp->IoStatus.Information);"),
    "work item is not returned":
        ("\tKeReleaseSemaphore (&queue->WorkItemSemaphore, IO_DISK_INCREMENT, 1, FALSE);\n\n\t// As in CompleteIrpWorkItemRoutine",
         "\t// As in CompleteIrpWorkItemRoutine"),
    "remove lock is not released":
        ("\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n}",
         "\tDecrementOutstandingIoCount (queue);\n}"),
    "outstanding IO count is not decremented":
        ("\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n}",
         "\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n}"),
    "read that is queued keeps the remove lock":
        ("irp)))\n\t{\n\t\tDecrementOutstandingIoCount (queue);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;",
         "irp)))\n\t{\n\t\tDecrementOutstandingIoCount (queue);\n\t\treturn FALSE;"),
    "read that is queued keeps the outstanding IO count":
        ("irp)))\n\t{\n\t\tDecrementOutstandingIoCount (queue);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;",
         "irp)))\n\t{\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;"),
    "read without a completion routine is sent to the host device":
        ("if (!NT_SUCCESS (IoSetCompletionRoutineEx (queue->DeviceObject, irp, InPlaceReadCompletionRoutine, queue, TRUE, TRUE, TRUE)))",
         "IoSetCompletionRoutineEx (queue->DeviceObject, irp, InPlaceReadCompletionRoutine, queue, TRUE, TRUE, TRUE);\n\tif (FALSE)"),
    "read without a completion routine keeps the remove lock of the IRP":
        ("\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n\t\tDecrementOutstandingIoCount (queue);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;",
         "\t\tDecrementOutstandingIoCount (queue);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;"),
    "read without a completion routine keeps the remove lock":
        ("\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n\t\tDecrementOutstandingIoCount (queue);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;",
         "\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n\t\tDecrementOutstandingIoCount (queue);\n\t\treturn FALSE;"),
    "read without a completion routine keeps the outstanding IO count":
        ("\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n\t\tDecrementOutstandingIoCount (queue);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;",
         "\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\t\treturn FALSE;"),
    "IRP is not marked pending":
        ("\tIoMarkIrpPending (irp);\n\tIoCallDriver", "\tIoCallDriver"),
    "dispatch routine keeps the remove lock":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n"),
    "dispatch routine keeps the outstanding IO count":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tIoCallDriver (hostDevice, irp);\n\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n"),
    "dispatch routine releases the remove lock before the host device is called":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n"),
    "dispatch routine releases the outstanding IO count before the host device is called":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tDecrementOutstandingIoCount (queue);\n\tIoCallDriver (hostDevice, irp);\n\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n"),
    "host device is accessed before the queue is held":
        ("\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tif (queue->StartPending", "\t(void) IoGetRelatedDeviceObject (queue->InPlaceReadFileObject);\n\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tif (queue->StartPending"),
    "completion thread is woken after the list lock was released":
        ("\tKeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);\n\tKeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);\n",
         "\tKeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);\n\tKeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);\n"),
}

# Conditions under which a read must be queued. Removing any of them must be detected.
CONDITIONS = (
    "KeGetCurrentIrql() > APC_LEVEL",
    "IoGetRemainingStackSize() < VC_INPLACE_READ_MIN_STACK_SIZE",
    "irpSp->MinorFunction != IRP_MN_NORMAL",
    "!irp->MdlAddress",
    "irp->MdlAddress->Next",
    "MmGetMdlByteCount (irp->MdlAddress) < length",
    "length == 0",
    "endOffset > (ULONGLONG) queue->VirtualDeviceLength",
    "(length & (queue->InPlaceReadSectorSize - 1)) != 0",
    "(hostOffset & (queue->InPlaceReadSectorSize - 1)) != 0",
    "(offset & (ENCRYPTION_DATA_UNIT_SIZE - 1)) != 0",
    "irp->CurrentLocation <= hostDevice->StackSize",
    "!(hostDevice->Flags & DO_DIRECT_IO)",
    "(((ULONG_PTR) MmGetMdlVirtualAddress (irp->MdlAddress)) & hostDevice->AlignmentRequirement) != 0",
    "!MmGetSystemAddressForMdlSafe (irp->MdlAddress, HighPagePriority | MdlMappingNoExecute)",
    "queue->StartPending",
    "queue->StopPending",
    "queue->SuspendPending",
    "queue->Suspended",
    "queue->ThreadBlockReadWrite",
    "!NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, queue))",
    "!NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, irp))",
    "IsWritePending (queue, (uint64) offset, length)",
)


def build_and_run(compiler, build, flags, code, types):
    (build / "inplace_read_types.inc").write_text(types)
    (build / "inplace_read_code.inc").write_text(code)
    exe = build / "windows_inplace_read_test"
    command = [compiler, "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror", *flags,
               f"-I{build}", str(ROOT / "Tests/windows_inplace_read_test.c"), "-pthread", "-o", str(exe)]
    result = subprocess.run(command, cwd=build, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return subprocess.run([str(exe)], cwd=build, capture_output=True, text=True, timeout=600)


def function(source, declaration, prefix=""):
    start = source.index(declaration)
    return prefix + source[start:source.index("{", start)] + block(source, start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path)
    args = parser.parse_args()
    compiler = shutil.which("clang") or shutil.which("gcc")
    if os.name == "nt" or not compiler:
        parser.error("clang or gcc on a system with pthreads is required")
    build = (args.build_dir or Path(tempfile.mkdtemp(prefix="vc-inplace-read-"))).resolve()
    build.mkdir(parents=True, exist_ok=True)

    header = (ROOT / "src/Driver/EncryptedIoQueue.h").read_text()
    types = header[header.index("#define TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE"):
                   header.index("NTSTATUS EncryptedIoQueueAddIrp")]
    source = (ROOT / "src/Driver/EncryptedIoQueue.c").read_text()
    driver = (ROOT / "src/Driver/Ntdriver.c").read_text()

    # A queued write must be removed from the list of pending writes before its IRP is completed
    queued = source[:source.index("/*\n  In-place reads")] + source[source.index("static VOID CompletionThreadProc("):]
    completions = [match.start() for match in re.finditer(r"TCCompleteDiskIrp ?\(", queued)]
    if len(completions) != 3:
        raise RuntimeError("Unexpected number of completions of queued IRPs")
    for position in completions:
        if "RemovePendingRequest (" not in queued[queued.rindex("\n", 0, queued.rindex("\n", 0, position)):position]:
            raise RuntimeError("Queued IRP is completed without removing it from the pending writes")

    code = "\n".join((
        function(driver, "BOOL RegionsOverlap (", "static "),
        source[source.index("static void DecrementOutstandingIoCount ("):source.index("static void AcquireFragmentBuffer (")],
        source[source.index("/*\n  In-place reads"):source.index("static VOID CompletionThreadProc(")],
        function(source, "NTSTATUS EncryptedIoQueueAddIrp (")))

    for name, flags in (("thread", ["-fsanitize=thread"]), ("address", ["-fsanitize=address,undefined"])):
        result = build_and_run(compiler, build, flags, code, types)
        print(f"{name} sanitizer: {result.stdout.strip()}")
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)

    mutations = dict(MUTATIONS)
    dispatch = block(code, code.index("BOOL EncryptedIoQueueTryInPlaceRead ("))
    for condition in CONDITIONS:
        if dispatch.count(condition) != 1:
            raise RuntimeError(f"Condition does not match the production source: {condition}")
        mutations[f"read is performed in place despite: {condition}"] = (dispatch, dispatch.replace(condition, "FALSE"))

    for name, (old, new) in mutations.items():
        if code.count(old) != 1:
            raise RuntimeError(f"Mutation does not match the production source: {name}")
        result = build_and_run(compiler, build, ["-Wno-unused", "-Wno-unused-parameter", "-Wno-uninitialized"], code.replace(old, new), types)
        if result.returncode == 0:
            raise RuntimeError(f"Mutation was not detected: {name}")
        lines = (result.stderr.strip() or f"exit code {result.returncode}").splitlines()
        print(f"detected: {name}: {lines[-1]}")


if __name__ == "__main__":
    main()
