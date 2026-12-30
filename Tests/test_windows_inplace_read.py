#!/usr/bin/env python3
"""Check in-place reads and direct writes of EncryptedIoQueue without loading a driver.

Run on a system with pthreads:
    python3 Tests/test_windows_inplace_read.py [--build-dir PATH]

The harness compiles the production code of in-place reads, of direct writes, of
the tracking of pending requests and of the completion of queued requests with
stubs of kernel primitives, of the host device and of the threads of the queue.
The host device, the encryption, the decryption and the work items can be held,
so the deterministic checks verify which reads may be performed in place and
which writes may be sent to the host device, how they are completed and that
erasing the keys waits for them. The random check verifies that each read returns
the data that was dispatched for writing before it and that the disk ends up
with the data dispatched last.
Each deliberate defect in MUTATIONS must make the harness fail. A mutation with
a third element is applied within the function of that declaration.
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
        ("pending = IsRequestListed (&queue->PendingWriteList, offset, length)\n\t\t|| IsRequestListed (&queue->DirectWriteList, offset, length);",
         "pending = IsRequestListed (&queue->DirectWriteList, offset, length);"),
    "read ignores an overlapping direct write":
        ("pending = IsRequestListed (&queue->PendingWriteList, offset, length)\n\t\t|| IsRequestListed (&queue->DirectWriteList, offset, length);",
         "pending = IsRequestListed (&queue->PendingWriteList, offset, length);"),
    "read ignores direct writes unless a write is queued":
        ("if (count == 0 && queue->DirectWriteCount == 0)", "if (count == 0)"),
    "read ignores the end of a pending write":
        ("listedOffset, listedOffset + listedLength - 1))", "listedOffset, listedOffset))"),
    "pending write ignores the end of the read":
        ("RegionsOverlap (offset, offset + length - 1, listedOffset,", "RegionsOverlap (offset, offset, listedOffset,"),
    "write next to the read is treated as overlapping":
        ("RegionsOverlap (offset, offset + length - 1, listedOffset,", "RegionsOverlap (offset, offset + length, listedOffset,"),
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
        ("\tif (!write)\n\t\tInterlockedDecrement (&queue->PendingReadCount);\n\n\tif (!NT_SUCCESS (KeWaitForSingleObject",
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
    "incomplete host read or write succeeds":
        ("if (NT_SUCCESS (irp->IoStatus.Status) && irp->IoStatus.Information != length)", "if (FALSE)"),
    "failed read reports transferred data":
        ("ULONG_PTR information = NT_SUCCESS (status) ? length : 0;", "ULONG_PTR information = length;"),
    "data is decrypted without protection of the keys":
        ("if (!ExAcquireRundownProtection (&queue->InPlaceReadKeyRundown))", "if (FALSE)"),
    "erasing the keys does not wait for reads":
        ("\tExWaitForRundownProtectionRelease (&queue->InPlaceReadKeyRundown);\n", ""),
    "read is completed by the completion thread":
        ("if (!NT_SUCCESS (KeWaitForSingleObject (&queue->WorkItemSemaphore, Executive, KernelMode, FALSE, NULL)))\n\t{\n\t\t// As in",
         "if (TRUE)\n\t{\n\t\t// As in"),
    "IRP is accessed after its completion":
        ("\tTCCompleteDiskIrp (irp, workItem->Status, information);\n\tOnHostRequestCompleted (queue, irp, write, information);",
         "\tTCCompleteDiskIrp (irp, workItem->Status, information);\n\tOnHostRequestCompleted (queue, irp, write, irp->IoStatus.Information);"),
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
        ("\tIoMarkIrpPending (irp);\n\tIoCallDriver (hostDevice, irp);", "\tIoCallDriver (hostDevice, irp);"),
    "dispatch routine keeps the remove lock":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n"),
    "dispatch routine keeps the outstanding IO count":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tIoCallDriver (hostDevice, irp);\n\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n"),
    "dispatch routine releases the remove lock before the host device is called":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n"),
    "dispatch routine releases the outstanding IO count before the host device is called":
        ("\tIoCallDriver (hostDevice, irp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n", "\tDecrementOutstandingIoCount (queue);\n\tIoCallDriver (hostDevice, irp);\n\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n"),
    "host device is accessed before the queue is held":
        ("\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tif (queue->StartPending", "\t(void) IoGetRelatedDeviceObject (queue->InPlaceReadFileObject);\n\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tif (queue->StartPending", "BOOL EncryptedIoQueueTryInPlaceRead ("),
    "completion thread is woken after the list lock was released":
        ("\tKeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);\n\tKeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);\n",
         "\tKeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);\n\tKeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);\n",
         "static NTSTATUS InPlaceReadCompletionRoutine ("),

    # Direct writes
    "queued read is not listed":
        ("\t\tInsertTailList (&queue->PendingQueuedReadList, PendingWriteLink (irp));\n\t\t++queue->PendingQueuedReadCount;\n", ""),
    "completed queued read remains listed":
        ("\t\tRemoveEntryList (PendingWriteLink (irp));\n\t\t--queue->PendingQueuedReadCount;\n", ""),
    "queued flush is not counted":
        ("\t\t++queue->PendingFlushCount;\n", ""),
    "completed flush remains counted":
        ("\t\t--queue->PendingFlushCount;\n", ""),
    "direct write is not listed":
        ("\t\t\tInsertTailList (&queue->DirectWriteList, PendingWriteLink (irp));\n\t\t\t++queue->DirectWriteCount;\n", ""),
    "direct write is not counted":
        ("\t\t\t++queue->DirectWriteCount;\n", ""),
    "write is linked before it has been encrypted":
        ("BeginDirectWrite (queue, NULL, (uint64) offset, length, hostOffset)", "BeginDirectWrite (queue, irp, (uint64) offset, length, hostOffset)"),
    "write that is queued anyway is encrypted first":
        ("(hostDevice->Flags & DO_DIRECT_IO) && BeginDirectWrite (queue, NULL, (uint64) offset, length, hostOffset)", "(hostDevice->Flags & DO_DIRECT_IO)"),
    "write is sent although a request it overlaps was queued while it was encrypted":
        ("\tif (!BeginDirectWrite (queue, irp, (uint64) offset, length, hostOffset))\n", "\tif (BeginDirectWrite (queue, irp, (uint64) offset, length, hostOffset), FALSE)\n"),
    "data of the caller is mapped for writing":
        ("HighPagePriority | MdlMappingNoExecute | MdlMappingNoWrite);", "HighPagePriority | MdlMappingNoExecute);"),
    "completed direct write remains listed":
        ("\tEndDirectWrite (queue, irp);\n\n\t// As in InPlaceReadCompletionRoutine", "\t// As in InPlaceReadCompletionRoutine"),
    "completed direct write remains counted":
        ("\tRemoveEntryList (PendingWriteLink (irp));\n\t--queue->DirectWriteCount;\n", "\tRemoveEntryList (PendingWriteLink (irp));\n"),
    "main thread is not woken when a direct write has been completed":
        ("\tKeSetEvent (&queue->DirectWriteCompletedEvent, IO_DISK_INCREMENT, FALSE);\n", ""),
    "queued request does not wait for the direct writes it overlaps":
        ("\t\tif (!inFlight)\n\t\t\tbreak;\n", "\t\tbreak;\n"),
    "queued request waits for one direct write only":
        ("\t\tKeWaitForSingleObject (&queue->DirectWriteCompletedEvent, Executive, KernelMode, FALSE, NULL);\n",
         "\t\tKeWaitForSingleObject (&queue->DirectWriteCompletedEvent, Executive, KernelMode, FALSE, NULL);\n\t\tbreak;\n"),
    "flush waits for no direct write":
        ("inFlight = all ? !IsListEmpty (&queue->DirectWriteList)\n\t\t\t:", "inFlight = all ? FALSE\n\t\t\t:"),
    "flush waits for the direct writes of one range only":
        ("inFlight = all ? !IsListEmpty (&queue->DirectWriteList)\n\t\t\t:", "inFlight ="),
    "write to the range of the read-ahead buffer is sent to the host device":
        ("&& !(queue->ReadAheadLength != 0\n", "&& !(FALSE\n"),
    "write next to the range of the read-ahead buffer is queued":
        ("(uint64) queue->ReadAheadOffset.QuadPart + queue->ReadAheadLength - 1)))", "(uint64) queue->ReadAheadOffset.QuadPart + queue->ReadAheadLength)))"),
    "range that a direct write is pending on is read ahead":
        ("\tif (queue->DirectWriteCount != 0 && length != 0)\n", "\tif (FALSE)\n"),
    "range of the read-ahead buffer is compared with offsets of the host device":
        ("(uint64) hostOffset - queue->InPlaceReadDataOffset, length);", "(uint64) hostOffset, length);"),
    "range of the read-ahead buffer is not set":
        ("\tqueue->ReadAheadOffset.QuadPart = hostOffset;\n\tqueue->ReadAheadLength = length;\n", ""),
    "host device receives the data unencrypted":
        ("\tEncryptDataUnitsCurrentThreadEx (buffer, &dataUnit, length / ENCRYPTION_DATA_UNIT_SIZE, queue->CryptoInfo);\n", ""),
    "data unit of a write omits the data area offset":
        ("dataUnit.Value = hostOffset / ENCRYPTION_DATA_UNIT_SIZE;", "dataUnit.Value = (uint64) offset / ENCRYPTION_DATA_UNIT_SIZE;"),
    "host offset of a write omits the data area offset":
        ("Write.ByteOffset.QuadPart = (LONGLONG) hostOffset;", "Write.ByteOffset.QuadPart = offset;"),
    "data of the caller is encrypted":
        ("\tmemcpy (buffer, data, length);\n", "\tmemcpy (buffer, data, length);\n\tdata[0] ^= 1;\n"),
    "write is encrypted without protection of the keys":
        ("if (!hostIrp || !ExAcquireRundownProtection (&queue->InPlaceReadKeyRundown))", "if (!hostIrp)"),
    "protection of the keys is not released after the encryption":
        ("\tExReleaseRundownProtection (&queue->InPlaceReadKeyRundown);\n\n\t// The queue writes through", "\t// The queue writes through"),
    "write is encrypted after the erasure of the keys has begun":
        ("\tif (queue->ThreadBlockReadWrite)\n\t{\n\t\tExReleaseRundownProtection (&queue->InPlaceReadKeyRundown);\n\t\tgoto queueWrite;\n\t}\n", ""),
    "protection of the keys is not released when the erasure has begun":
        ("\tif (queue->ThreadBlockReadWrite)\n\t{\n\t\tExReleaseRundownProtection (&queue->InPlaceReadKeyRundown);\n\t\tgoto queueWrite;",
         "\tif (queue->ThreadBlockReadWrite)\n\t{\n\t\tgoto queueWrite;"),
    "host device receives a write without write-through":
        ("\thostIrpSp->Flags = SL_WRITE_THROUGH;\n", ""),
    "host device receives a write without a file object":
        ("\thostIrpSp->FileObject = queue->InPlaceReadFileObject;\n", ""),
    "host device receives a cached write":
        ("\thostIrp->Flags = IRP_NOCACHE;\n", ""),
    "host device receives a write of unknown mode":
        ("\thostIrp->RequestorMode = KernelMode;\n", ""),
    "host device receives a write with the thread of the caller":
        ("\thostIrp->RequestorMode = KernelMode;\n", "\thostIrp->RequestorMode = KernelMode;\n\thostIrp->Tail.Overlay.Thread = irp->Tail.Overlay.Thread;\n"),
    "MDL of the buffer is not built":
        ("\tMmBuildMdlForNonPagedPool (hostMdl);\n", ""),
    "status of the host device is not passed on":
        ("\tirp->IoStatus = hostIrp->IoStatus;\n", ""),
    "buffer of a completed write is not freed":
        ("\tTCfree (DirectWriteBuffer (irp));\n", ""),
    "MDL of a completed write is not freed":
        ("\tIoFreeMdl (hostIrp->MdlAddress);\n", ""),
    "IRP of a completed write is not freed":
        ("\tIoFreeIrp (hostIrp);\n\tTCfree (DirectWriteBuffer (irp));", "\tTCfree (DirectWriteBuffer (irp));"),
    "buffer of a write that is queued after all is not freed":
        ("\tif (buffer)\n\t\tTCfree (buffer);\n", ""),
    "MDL of a write that is queued after all is not freed":
        ("\tif (hostMdl)\n\t\tIoFreeMdl (hostMdl);\n", ""),
    "IRP of a write that is queued after all is not freed":
        ("\tif (hostIrp)\n\t\tIoFreeIrp (hostIrp);\n", ""),
    "write without a completion routine remains listed":
        ("\t\tEndDirectWrite (queue, irp);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n", "\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n"),
    "write that is queued after all keeps the outstanding IO count":
        ("\t\tTCfree (buffer);\n\n\tDecrementOutstandingIoCount (queue);\n", "\t\tTCfree (buffer);\n\n"),
    "write that is queued after all keeps the remove lock":
        ("\t\tTCfree (buffer);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n",
         "\t\tTCfree (buffer);\n\n\tDecrementOutstandingIoCount (queue);\n"),
    "write without a completion routine is sent to the host device":
        ("if (!NT_SUCCESS (IoSetCompletionRoutineEx (queue->DeviceObject, hostIrp, DirectWriteCompletionRoutine, irp,\n\t\tTRUE, TRUE, TRUE)))",
         "IoSetCompletionRoutineEx (queue->DeviceObject, hostIrp, DirectWriteCompletionRoutine, irp, TRUE, TRUE, TRUE);\n\tif (FALSE)"),
    "write without a completion routine keeps the remove lock of the IRP":
        ("\t\tEndDirectWrite (queue, irp);\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n", "\t\tEndDirectWrite (queue, irp);\n"),
    "write that may no longer be sent keeps the remove lock of the IRP":
        ("hostOffset))\n\t{\n\t\tIoReleaseRemoveLock (&queue->RemoveLock, irp);\n\t\tgoto queueWrite;", "hostOffset))\n\t{\n\t\tgoto queueWrite;"),
    "direct write does not hold the remove lock":
        ("\tif (!NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, irp)))\n\t\tgoto queueWrite;\n", ""),
    "direct write does not hold the outstanding IO count":
        ("\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tIoMarkIrpPending (irp);\n\tIoCallDriver (hostDevice, hostIrp);",
         "\tIoMarkIrpPending (irp);\n\tIoCallDriver (hostDevice, hostIrp);"),
    "IRP of a direct write is not marked pending":
        ("\tIoMarkIrpPending (irp);\n\tIoCallDriver (hostDevice, hostIrp);", "\tIoCallDriver (hostDevice, hostIrp);"),
    "dispatch routine keeps the remove lock after a direct write":
        ("\tIoCallDriver (hostDevice, hostIrp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n",
         "\tIoCallDriver (hostDevice, hostIrp);\n\n\tDecrementOutstandingIoCount (queue);\n"),
    "dispatch routine keeps the outstanding IO count after a direct write":
        ("\tIoCallDriver (hostDevice, hostIrp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n",
         "\tIoCallDriver (hostDevice, hostIrp);\n\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n"),
    "dispatch routine releases the queue before the host device is called for a write":
        ("\tIoCallDriver (hostDevice, hostIrp);\n\n\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n",
         "\tDecrementOutstandingIoCount (queue);\n\tIoReleaseRemoveLock (&queue->RemoveLock, queue);\n\tIoCallDriver (hostDevice, hostIrp);\n\n"),
    "host device is accessed for a write before the queue is held":
        ("\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tif (queue->StartPending",
         "\t(void) IoGetRelatedDeviceObject (queue->InPlaceReadFileObject);\n\tInterlockedIncrement (&queue->OutstandingIoCount);\n\n\tif (queue->StartPending",
         "BOOL EncryptedIoQueueTryDirectWrite ("),
    "completion thread is woken for a write after the list lock was released":
        ("\tKeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);\n\tKeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);\n",
         "\tKeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);\n\tKeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);\n",
         "static NTSTATUS DirectWriteCompletionRoutine ("),
    "completed write is decrypted":
        ("\t\tif (irpSp->MajorFunction == IRP_MJ_WRITE)\n\t\t\tCompleteHostRequest", "\t\tif (FALSE)\n\t\t\tCompleteHostRequest"),
    "completed write is counted as a read":
        ("InterlockedExchangeAdd64 (write ? &queue->TotalBytesWritten : &queue->TotalBytesRead, (LONG64) information);",
         "InterlockedExchangeAdd64 (&queue->TotalBytesRead, (LONG64) information);"),
    "completed write decrements the pending reads":
        ("\tif (!write)\n\t\tInterlockedDecrement (&queue->PendingReadCount);\n", "\tInterlockedDecrement (&queue->PendingReadCount);\n"),
    "status of a completed write is that of a read":
        ("CompleteHostRequest (queue, irp, TRUE, length, GetHostRequestStatus (irp, length));",
         "CompleteHostRequest (queue, irp, TRUE, length, STATUS_SUCCESS);"),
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

# Conditions under which a write must be queued, and what makes each of them never hold
WRITE_CONDITIONS = tuple((condition, "FALSE") for condition in (
    "!queue->DirectWritesAllowed",
    "KeGetCurrentIrql() > APC_LEVEL",
    "IoGetRemainingStackSize() < VC_INPLACE_READ_MIN_STACK_SIZE",
    "irpSp->MinorFunction != IRP_MN_NORMAL",
    "!irp->MdlAddress",
    "irp->MdlAddress->Next",
    "MmGetMdlByteCount (irp->MdlAddress) < length",
    "length == 0",
    "length > VC_DIRECT_WRITE_MAX_LENGTH",
    "endOffset > (ULONGLONG) queue->VirtualDeviceLength",
    "(length & (queue->InPlaceReadSectorSize - 1)) != 0",
    "(hostOffset & (queue->InPlaceReadSectorSize - 1)) != 0",
    "(offset & (ENCRYPTION_DATA_UNIT_SIZE - 1)) != 0",
    "queue->StartPending",
    "queue->StopPending",
    "queue->SuspendPending",
    "queue->Suspended",
    "!NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, queue))",
)) + (
    ("(hostDevice->Flags & DO_DIRECT_IO) && ", ""),
    ("if (buffer && (((ULONG_PTR) buffer) & hostDevice->AlignmentRequirement) == 0)", "if (buffer)"),
    ("if (data)\n\t\tbuffer", "if (TRUE)\n\t\tbuffer"),
)

# Conditions under which a write may be sent to the host device. Removing any of them must be detected.
BEGIN_CONDITIONS = (
    "queue->PendingFlushCount == 0",
    "queue->DirectWriteCount < VC_DIRECT_WRITE_MAX_IN_FLIGHT",
    "queue->PendingWriteCount <= VC_DIRECT_WRITE_MAX_QUEUED_REQUESTS",
    "queue->PendingQueuedReadCount <= VC_DIRECT_WRITE_MAX_QUEUED_REQUESTS",
    "!IsRequestListed (&queue->PendingWriteList, offset, length)",
    "!IsRequestListed (&queue->PendingQueuedReadList, offset, length)",
    "!IsRequestListed (&queue->DirectWriteList, offset, length)",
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


def check_callers(source, driver):
    """The harness does not compile the threads of the queue and the dispatch routine: check their calls."""
    main = source[source.index("static VOID MainThreadProc ("):source.index("NTSTATUS EncryptedIoQueueAddIrp (")]
    wait = "WaitForDirectWrites (queue, item->Flush, (uint64) item->OriginalOffset.QuadPart, item->OriginalLength);"
    if main.count(wait) != 1 or source.count("WaitForDirectWrites (") != 2:
        raise RuntimeError("The main thread must wait for direct writes once per request")
    position = main.index(wait)
    # The wait precedes everything the main thread does with a read, a write or a flush, and uses the offset
    # within the volume
    for later in ("if (item->Flush)", "// Validate offset and length", "item->OriginalOffset.QuadPart = addResult;",
                  "MapIrpDataBuffer", "TCReadDevice"):
        if later not in main or main.index(later) < position:
            raise RuntimeError(f"The main thread does not wait for direct writes before: {later}")
    for earlier in ("item->OriginalOffset = irpSp->Parameters.Write.ByteOffset;", "item->Flush = TRUE;"):
        if earlier not in main or main.index(earlier) > position:
            raise RuntimeError(f"The main thread waits for direct writes before: {earlier}")

    io = source[source.index("static VOID IoThreadProc ("):source.index("static VOID MainThreadProc (")]
    if ("if (SetReadAheadRange (queue, queue->LastReadOffset.QuadPart + queue->LastReadLength, queue->LastReadLength)\n" not in io
            or source.count("ReadAheadOffset.QuadPart = ") != 1
            or source.count("queue->ReadAheadLength = ") != 3):
        raise RuntimeError("The range of the read-ahead buffer must be set by SetReadAheadRange only")

    if ("? EncryptedIoQueueTryInPlaceRead (&Extension->Queue, Irp)\n"
            "\t\t\t\t: EncryptedIoQueueTryDirectWrite (&Extension->Queue, Irp))" not in driver
            or driver.count("EncryptedIoQueueTryDirectWrite (") != 1):
        raise RuntimeError("Unexpected dispatch of writes")
    if ("Extension->Queue.DirectWritesAllowed = !Extension->bReadOnly\n"
            "\t\t\t&& !Extension->cryptoInfo->bProtectHiddenVolume\n\t\t\t&& !IsRamEncryptionEnabled();" not in driver
            or driver.count("DirectWritesAllowed = ") != 2):
        raise RuntimeError("Unexpected conditions for direct writes at mount")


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

    check_callers(source, driver)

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

    dispatch = block(code, code.index("BOOL EncryptedIoQueueTryDirectWrite ("))
    for condition, replacement in WRITE_CONDITIONS:
        if dispatch.count(condition) != 1:
            raise RuntimeError(f"Condition does not match the production source: {condition}")
        mutations[f"write is sent to the host device despite: {condition}"] = (dispatch, dispatch.replace(condition, replacement))

    begin = block(code, code.index("static BOOL BeginDirectWrite ("))
    for condition in BEGIN_CONDITIONS:
        if begin.count(condition) != 1:
            raise RuntimeError(f"Condition does not match the production source: {condition}")
        mutations[f"write is sent to the host device without: {condition}"] = (begin, begin.replace(condition, "TRUE"))

    for name, (old, new, *scope) in mutations.items():
        mutated = code
        if scope:
            body = block(code, code.index(scope[0]))
            if code.count(body) != 1 or body.count(old) != 1:
                raise RuntimeError(f"Mutation does not match the production source: {name}")
            mutated = code.replace(body, body.replace(old, new))
        elif code.count(old) != 1:
            raise RuntimeError(f"Mutation does not match the production source: {name}")
        else:
            mutated = code.replace(old, new)
        result = build_and_run(compiler, build, ["-Wno-unused", "-Wno-unused-parameter", "-Wno-uninitialized", "-DTEST_TIMEOUT=90"], mutated, types)
        if result.returncode == 0:
            raise RuntimeError(f"Mutation was not detected: {name}")
        lines = (result.stderr.strip() or f"exit code {result.returncode}").splitlines()
        print(f"detected: {name}: {lines[-1]}")


if __name__ == "__main__":
    main()
