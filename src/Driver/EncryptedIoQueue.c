/*
 Derived from source code of TrueCrypt 7.1a, which is
 Copyright (c) 2008-2012 TrueCrypt Developers Association and which is governed
 by the TrueCrypt License 3.0.

 Modifications and additions to the original source code (contained in this file)
 and all other portions of this file are Copyright (c) 2013-2026 AM Crypto
 and are governed by the Apache License 2.0 the full text of which is
 contained in the file License.txt included in VeraCrypt binary and source
 code distribution packages.
*/

#include "TCdefs.h"
#include "Apidrvr.h"
#include "Ntdriver.h"
#include "DriveFilter.h"
#include "EncryptedIoQueue.h"
#include "EncryptionThreadPool.h"
#include "Volumes.h"
#include <IntSafe.h>

// Returns STATUS_SUCCESS on success and sets *outVa.
// On failure, returns STATUS_INVALID_USER_BUFFER or STATUS_INSUFFICIENT_RESOURCES
// and leaves *outVa as NULL. If *outTempMdl not NULL, the caller must unlock/free it at completion.
__drv_maxIRQL(APC_LEVEL) static NTSTATUS
	MapIrpDataBuffer(
		_In_ PIRP irp,
		_In_ BOOL isWriteIRP, // TRUE for IRP_MJ_WRITE (we READ from caller buffer)
		_In_ ULONG length,
		_Outptr_result_bytebuffer_(length) PUCHAR *outVa,
		_Outptr_result_maybenull_ PMDL *outTempMdl)
{
	ULONG mapFlags = HighPagePriority | MdlMappingNoExecute;
	PUCHAR va = NULL;

	ASSERT(outVa && outTempMdl);
	*outVa = NULL;
	*outTempMdl = NULL;

	ASSERT(KeGetCurrentIrql() <= APC_LEVEL);

	if (length == 0)
		return STATUS_INVALID_PARAMETER;

	// If this is a WRITE IRP we only read from caller’s buffer: ask for a no-write mapping.
	if (isWriteIRP)
		mapFlags |= MdlMappingNoWrite;

	// --- Direct I/O ---
	if (irp->MdlAddress)
	{
		if (MmGetMdlByteCount(irp->MdlAddress) < length)
			return STATUS_INVALID_USER_BUFFER; // caller asked for more than mapped

		va = (PUCHAR)MmGetSystemAddressForMdlSafe(irp->MdlAddress, mapFlags);
		if (!va)
			return STATUS_INSUFFICIENT_RESOURCES; // low PTEs, etc.

		*outVa = va;
		return STATUS_SUCCESS;
	}

	// --- Buffered I/O ---
	if (irp->AssociatedIrp.SystemBuffer)
	{
		*outVa = (PUCHAR)irp->AssociatedIrp.SystemBuffer;
		return STATUS_SUCCESS;
	}

	// --- Neither I/O ---
	if (!irp->UserBuffer)
		return STATUS_INVALID_USER_BUFFER;

	PMDL mdl = IoAllocateMdl(irp->UserBuffer, length, FALSE, FALSE, NULL);
	if (!mdl)
		return STATUS_INSUFFICIENT_RESOURCES;

	__try
	{
		// For WRITE IRPs we read from user => IoReadAccess.
		// For READ IRPs we write to user => IoWriteAccess.
		MmProbeAndLockPages(mdl, irp->RequestorMode, isWriteIRP ? IoReadAccess : IoWriteAccess);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		IoFreeMdl(mdl);
		return STATUS_INVALID_USER_BUFFER; // bad pointer/range/rights
	}

	va = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, mapFlags);
	if (!va)
	{
		MmUnlockPages(mdl);
		IoFreeMdl(mdl);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	*outTempMdl = mdl;
	*outVa = va;
	return STATUS_SUCCESS;
}

static void AcquireBufferPoolMutex (EncryptedIoQueue *queue)
{
	NTSTATUS status;

	status = KeWaitForMutexObject (&queue->BufferPoolMutex, Executive, KernelMode, FALSE, NULL);
	if (!NT_SUCCESS (status))
		TC_BUG_CHECK (status);
}


static void ReleaseBufferPoolMutex (EncryptedIoQueue *queue)
{
	KeReleaseMutex (&queue->BufferPoolMutex, FALSE);
}


static void *GetPoolBuffer (EncryptedIoQueue *queue, ULONG requestedSize)
{
	EncryptedIoQueueBuffer *buffer;
	void *bufferAddress = NULL;
	BOOL requestedSizePresentInPool = FALSE;

	while (TRUE)
	{
		AcquireBufferPoolMutex (queue);

		for (buffer = queue->FirstPoolBuffer; ; buffer = buffer->NextBuffer)
		{
			if (buffer && buffer->Size == requestedSize)
			{
				requestedSizePresentInPool = TRUE;

				if (!buffer->InUse)
				{
					// Reuse a free buffer
					buffer->InUse = TRUE;
					bufferAddress = buffer->Address;
					break;
				}
			}

			if (!buffer || !buffer->NextBuffer)
			{
				EncryptedIoQueueBuffer *newBuffer;

				if (requestedSizePresentInPool && !queue->StartPending)
					break;

				// Allocate a new buffer
				newBuffer = TCalloc (sizeof (EncryptedIoQueueBuffer));
				if (!newBuffer)
				{
					bufferAddress = NULL;
					break;
				}

				bufferAddress = TCalloc (requestedSize);
				if (bufferAddress)
				{
					newBuffer->NextBuffer = NULL;
					newBuffer->Address = bufferAddress;
					newBuffer->Size = requestedSize;
					newBuffer->InUse = TRUE;

					if (!buffer)
						queue->FirstPoolBuffer = newBuffer;
					else
						buffer->NextBuffer = newBuffer;
				}
				else
					TCfree (newBuffer);

				break;
			}
		}

		ReleaseBufferPoolMutex (queue);

		if (bufferAddress || !requestedSizePresentInPool || queue->StartPending)
			break;

		KeWaitForSingleObject (&queue->PoolBufferFreeEvent, Executive, KernelMode, FALSE, NULL);
	}

	return bufferAddress;
}


static void ReleasePoolBuffer (EncryptedIoQueue *queue, void *address)
{
	EncryptedIoQueueBuffer *buffer;
	AcquireBufferPoolMutex (queue);

	for (buffer = queue->FirstPoolBuffer; buffer != NULL; buffer = buffer->NextBuffer)
	{
		if (buffer->Address == address)
		{
			ASSERT (buffer->InUse);

			buffer->InUse = FALSE;
			break;
		}
	}

	ReleaseBufferPoolMutex (queue);
	KeSetEvent (&queue->PoolBufferFreeEvent, IO_DISK_INCREMENT, FALSE);
}


static void FreePoolBuffers (EncryptedIoQueue *queue)
{
	EncryptedIoQueueBuffer *buffer;
	AcquireBufferPoolMutex (queue);

	for (buffer = queue->FirstPoolBuffer; buffer != NULL; )
	{
		EncryptedIoQueueBuffer *nextBuffer = buffer->NextBuffer;

		ASSERT (!buffer->InUse || queue->StartPending);

		TCfree (buffer->Address);
		TCfree (buffer);

		buffer = nextBuffer;
	}

	queue->FirstPoolBuffer = NULL;
	ReleaseBufferPoolMutex (queue);
}


static void DecrementOutstandingIoCount (EncryptedIoQueue *queue)
{
	if (InterlockedDecrement (&queue->OutstandingIoCount) == 0 && (queue->SuspendPending || queue->StopPending))
		KeSetEvent (&queue->NoOutstandingIoEvent, IO_DISK_INCREMENT, FALSE);
}


/*
  Pending requests

  If the reads of a volume may be performed in place, every queued read or write is linked to a list until it is completed, queued flushes
  are counted, and every read, queued or performed in place, is counted in PendingReadCount while it is pending. A
  write that has been sent to the host device (see "Direct writes" below) is linked to DirectWriteList until the host
  device has completed it. A read may be performed in place, and a write sent to the host device, only if it overlaps
  none of the requests it must not overtake. The list entry is stored in Tail.Overlay.DriverContext of the IRP, which
  belongs to the driver owning the IRP and which the queue does not use otherwise.
*/

#define PendingWriteLink(irp) ((PLIST_ENTRY) &(irp)->Tail.Overlay.DriverContext[0])

// A direct write also stores its queue and its buffer there
#define DirectWriteQueue(irp) ((irp)->Tail.Overlay.DriverContext[2])
#define DirectWriteBuffer(irp) ((irp)->Tail.Overlay.DriverContext[3])

C_ASSERT (sizeof (((PIRP) 0)->Tail.Overlay.DriverContext) >= sizeof (LIST_ENTRY) + 2 * sizeof (PVOID));

// The range of a listed request is read from Parameters.Write, whether it is a read or a write
C_ASSERT (FIELD_OFFSET (IO_STACK_LOCATION, Parameters.Read.ByteOffset)
	== FIELD_OFFSET (IO_STACK_LOCATION, Parameters.Write.ByteOffset));
C_ASSERT (FIELD_OFFSET (IO_STACK_LOCATION, Parameters.Read.Length)
	== FIELD_OFFSET (IO_STACK_LOCATION, Parameters.Write.Length));


static void AddPendingRequest (EncryptedIoQueue *queue, PIRP irp)
{
	UCHAR function = IoGetCurrentIrpStackLocation (irp)->MajorFunction;
	KIRQL irql;

	if (!queue->InPlaceReadFileObject)
		return;

	if (function == IRP_MJ_READ)
	{
		InterlockedIncrement (&queue->PendingReadCount);
	}

	KeAcquireSpinLock (&queue->PendingWriteLock, &irql);

	if (function == IRP_MJ_READ)
	{
		InsertTailList (&queue->PendingQueuedReadList, PendingWriteLink (irp));
		++queue->PendingQueuedReadCount;
	}
	else if (function == IRP_MJ_WRITE)
	{
		InsertTailList (&queue->PendingWriteList, PendingWriteLink (irp));
		++queue->PendingWriteCount;
	}
	else if (function == IRP_MJ_FLUSH_BUFFERS)
	{
		++queue->PendingFlushCount;
	}

	KeReleaseSpinLock (&queue->PendingWriteLock, irql);
}


// Must be called before a queued IRP is completed
static void RemovePendingRequest (EncryptedIoQueue *queue, PIRP irp)
{
	UCHAR function = IoGetCurrentIrpStackLocation (irp)->MajorFunction;
	KIRQL irql;

	if (!queue->InPlaceReadFileObject)
		return;

	if (function == IRP_MJ_READ)
	{
		InterlockedDecrement (&queue->PendingReadCount);
	}

	KeAcquireSpinLock (&queue->PendingWriteLock, &irql);

	if (function == IRP_MJ_READ)
	{
		RemoveEntryList (PendingWriteLink (irp));
		--queue->PendingQueuedReadCount;
	}
	else if (function == IRP_MJ_WRITE)
	{
		RemoveEntryList (PendingWriteLink (irp));
		--queue->PendingWriteCount;
	}
	else if (function == IRP_MJ_FLUSH_BUFFERS)
	{
		--queue->PendingFlushCount;
	}

	KeReleaseSpinLock (&queue->PendingWriteLock, irql);
}


// Returns TRUE if a request of the list overlaps the range. PendingWriteLock must be held.
static BOOL IsRequestListed (PLIST_ENTRY list, uint64 offset, ULONG length)
{
	PLIST_ENTRY entry;

	for (entry = list->Flink; entry != list; entry = entry->Flink)
	{
		PIRP listed = CONTAINING_RECORD (entry, IRP, Tail.Overlay.DriverContext);
		PIO_STACK_LOCATION listedSp = IoGetCurrentIrpStackLocation (listed);
		uint64 listedOffset = (uint64) listedSp->Parameters.Write.ByteOffset.QuadPart;
		ULONG listedLength = listedSp->Parameters.Write.Length;

		if (listedLength != 0
			&& RegionsOverlap (offset, offset + length - 1, listedOffset, listedOffset + listedLength - 1))
		{
			return TRUE;
		}
	}

	return FALSE;
}


// Returns TRUE if a write that was dispatched before the call, and that the host device has not completed, may
// overlap the range. A write being dispatched concurrently may be missed: it is not ordered relative to the caller.
static BOOL IsWritePending (EncryptedIoQueue *queue, uint64 offset, ULONG length)
{
	BOOL pending;
	LONG count = queue->PendingWriteCount;
	KIRQL irql;

	if (count == 0 && queue->DirectWriteCount == 0)
		return FALSE;

	// The lists are examined at raised IRQL. Do not walk a long list for every read.
	if (count > VC_INPLACE_READ_MAX_PENDING_WRITES)
		return TRUE;

	KeAcquireSpinLock (&queue->PendingWriteLock, &irql);

	pending = IsRequestListed (&queue->PendingWriteList, offset, length)
		|| IsRequestListed (&queue->DirectWriteList, offset, length);

	KeReleaseSpinLock (&queue->PendingWriteLock, irql);
	return pending;
}


// Links a write to DirectWriteList if it may be sent to the host device now. It may not overtake a queued flush or
// a queued request it overlaps, and it may not be concurrent with a direct write it overlaps. A write to the range
// of the read-ahead buffer is queued as well: the IO thread then invalidates that buffer, as before.
// Once the write is linked, an overlapping request dispatched later is queued, and the main thread processes it
// only after EndDirectWrite. The caller therefore links the write only when it is ready to be sent. If irp is NULL,
// the write is not linked: the caller learns whether encrypting it is worthwhile.
static BOOL BeginDirectWrite (EncryptedIoQueue *queue, PIRP irp, uint64 offset, ULONG length, uint64 hostOffset)
{
	BOOL begun = FALSE;
	KIRQL irql;

	KeAcquireSpinLock (&queue->PendingWriteLock, &irql);

	if (queue->PendingFlushCount == 0
		&& queue->DirectWriteCount < VC_DIRECT_WRITE_MAX_IN_FLIGHT
		&& queue->PendingWriteCount <= VC_DIRECT_WRITE_MAX_QUEUED_REQUESTS
		&& queue->PendingQueuedReadCount <= VC_DIRECT_WRITE_MAX_QUEUED_REQUESTS
		&& !IsRequestListed (&queue->PendingWriteList, offset, length)
		&& !IsRequestListed (&queue->PendingQueuedReadList, offset, length)
		&& !IsRequestListed (&queue->DirectWriteList, offset, length)
		&& !(queue->ReadAheadLength != 0
			&& RegionsOverlap (hostOffset, hostOffset + length - 1, (uint64) queue->ReadAheadOffset.QuadPart,
				(uint64) queue->ReadAheadOffset.QuadPart + queue->ReadAheadLength - 1)))
	{
		if (irp)
		{
			InsertTailList (&queue->DirectWriteList, PendingWriteLink (irp));
			++queue->DirectWriteCount;
		}

		begun = TRUE;
	}

	KeReleaseSpinLock (&queue->PendingWriteLock, irql);
	return begun;
}


// Called at IRQL <= DISPATCH_LEVEL when the host device has completed a direct write, or when the write could not be
// sent after all
static void EndDirectWrite (EncryptedIoQueue *queue, PIRP irp)
{
	KIRQL irql;

	KeAcquireSpinLock (&queue->PendingWriteLock, &irql);
	RemoveEntryList (PendingWriteLink (irp));
	--queue->DirectWriteCount;
	KeSetEvent (&queue->DirectWriteCompletedEvent, IO_DISK_INCREMENT, FALSE);
	KeReleaseSpinLock (&queue->PendingWriteLock, irql);
}


// Called by the main thread before it processes a queued request. Waits until the host device has completed the
// direct writes that were dispatched before the request: all of them for a flush, otherwise those overlapping the
// range. None is begun while the request is queued (see BeginDirectWrite), so the wait ends.
static void WaitForDirectWrites (EncryptedIoQueue *queue, BOOL all, uint64 offset, ULONG length)
{
	BOOL inFlight;
	KIRQL irql;

	while (queue->DirectWriteCount != 0)
	{
		KeAcquireSpinLock (&queue->PendingWriteLock, &irql);
		inFlight = all ? !IsListEmpty (&queue->DirectWriteList)
			: (length != 0 && IsRequestListed (&queue->DirectWriteList, offset, length));
		KeReleaseSpinLock (&queue->PendingWriteLock, irql);

		if (!inFlight)
			break;

		KeWaitForSingleObject (&queue->DirectWriteCompletedEvent, Executive, KernelMode, FALSE, NULL);
	}
}


// Called by the IO thread before it reads ahead. Sets the range of the read-ahead buffer and returns FALSE if the
// host device has not completed a direct write to that range: the range must not be read then. As long as the range
// is set, no write to it is sent to the host device (see BeginDirectWrite).
static BOOL SetReadAheadRange (EncryptedIoQueue *queue, LONGLONG hostOffset, ULONG length)
{
	BOOL unwritten = TRUE;
	KIRQL irql;

	KeAcquireSpinLock (&queue->PendingWriteLock, &irql);

	queue->ReadAheadOffset.QuadPart = hostOffset;
	queue->ReadAheadLength = length;

	if (queue->DirectWriteCount != 0 && length != 0)
		unwritten = !IsRequestListed (&queue->DirectWriteList, (uint64) hostOffset - queue->InPlaceReadDataOffset, length);

	KeReleaseSpinLock (&queue->PendingWriteLock, irql);
	return unwritten;
}


static void OnItemCompleted (EncryptedIoQueueItem *item, BOOL freeItem)
{
	if (item->TempUserMdl) {
		MmUnlockPages(item->TempUserMdl);
		IoFreeMdl(item->TempUserMdl);
		item->TempUserMdl = NULL;
	}

	DecrementOutstandingIoCount (item->Queue);
	IoReleaseRemoveLock (&item->Queue->RemoveLock, item->OriginalIrp);

	if (NT_SUCCESS (item->Status) && !item->Flush)
	{
		if (item->Write)
			InterlockedExchangeAdd64 (&item->Queue->TotalBytesWritten, item->OriginalLength);	// As for reads
		else
			InterlockedExchangeAdd64 (&item->Queue->TotalBytesRead, item->OriginalLength);	// Also updated by in-place reads
	}

	if (freeItem)
		ReleasePoolBuffer (item->Queue, item);
}


static NTSTATUS CompleteOriginalIrp (EncryptedIoQueueItem *item, NTSTATUS status, ULONG_PTR information)
{
#ifdef TC_TRACE_IO_QUEUE
	Dump ("< %I64d [%I64d] %c status=%x info=%I64d\n", item->OriginalIrpOffset, GetElapsedTime (&item->Queue->LastPerformanceCounter), item->Write ? 'W' : 'R', status, (int64) information);
#endif

	RemovePendingRequest (item->Queue, item->OriginalIrp);
	TCCompleteDiskIrp (item->OriginalIrp, status, information);

	item->Status = status;
	OnItemCompleted (item, TRUE);

	return status;
}


static void AcquireFragmentBuffer (EncryptedIoQueue *queue, uint8 *buffer)
{
	NTSTATUS status = STATUS_INVALID_PARAMETER;

	if (buffer == queue->FragmentBufferA)
	{
		status = KeWaitForSingleObject (&queue->FragmentBufferAFreeEvent, Executive, KernelMode, FALSE, NULL);
	}
	else if (buffer == queue->FragmentBufferB)
	{
		status = KeWaitForSingleObject (&queue->FragmentBufferBFreeEvent, Executive, KernelMode, FALSE, NULL);
	}

	if (!NT_SUCCESS (status))
		TC_BUG_CHECK (status);
}


static void ReleaseFragmentBuffer (EncryptedIoQueue *queue, uint8 *buffer)
{
	if (buffer == queue->FragmentBufferA)
	{
		KeSetEvent (&queue->FragmentBufferAFreeEvent, IO_DISK_INCREMENT, FALSE);
	}
	else if (buffer == queue->FragmentBufferB)
	{
		KeSetEvent (&queue->FragmentBufferBFreeEvent, IO_DISK_INCREMENT, FALSE);
	}
	else
	{
		TC_BUG_CHECK (STATUS_INVALID_PARAMETER);
	}
}

BOOL
UpdateBuffer(
	uint8* buffer,
	uint8* secRegion,
	SIZE_T     secRegionSize,
	uint64     bufferDiskOffset,
	uint32     bufferLength,
	BOOL       doUpdate
)
{
	uint64       intersectStart;
	uint32       intersectLength;
	uint32       i;
	BOOL         updated = FALSE;

	if (secRegion == NULL || !BootSecRegionHandoffValid ())
		return FALSE;

	// The handoff was validated once when it was copied. Use those sector
	// records instead of trusting the list in the buffer again.
	UNREFERENCED_PARAMETER (secRegion);
	UNREFERENCED_PARAMETER (secRegionSize);
	for (i = 0; i < 15; ++i) {
		uint64 sectorStart;
		uint32 sectorLength32;
		uint64 sectorLength;
		uint8 *sectorData = BootSecRegionSector (i, &sectorStart, &sectorLength32);
		if (sectorData == NULL)
			continue;
		{
			sectorLength = sectorLength32;
			if (sectorLength == 0)
				continue;

			// Safely compute inclusive end = start + length - 1
			ULONGLONG secEnd, tmp;
			if (FAILED(ULongLongAdd(sectorStart, sectorLength, &tmp)) || tmp == 0)
				continue; // invalid descriptor (overflow or zero)
			secEnd = tmp - 1;

			GetIntersection(
				bufferDiskOffset, bufferLength,
				sectorStart, secEnd,
				&intersectStart, &intersectLength
			);

			if (intersectLength != 0) {
				uint64 bufferPos = intersectStart - bufferDiskOffset;
				uint64 sectorPos = intersectStart - sectorStart;

				// Check buffer boundaries using safe add
				ULONGLONG bufEndCheck;
				if (FAILED(ULongLongAdd(bufferPos, (ULONGLONG)intersectLength, &bufEndCheck)) ||
					bufEndCheck > (ULONGLONG)bufferLength)
					continue; // Intersection out of buffer range

				// Check the validated sector record using safe add
				ULONGLONG sectorEndCheck;
				if (FAILED(ULongLongAdd(sectorPos, (ULONGLONG)intersectLength, &sectorEndCheck)) ||
					sectorEndCheck > sectorLength)
					continue;

				updated = TRUE;
				if (doUpdate && buffer != NULL) {
					BootSecRegionCopy (buffer + bufferPos, sectorData + sectorPos, intersectLength);
				}
				else {
					// If no update is needed but intersection found
					return TRUE;
				}
			}
		}
	}
	return updated;
}

static VOID CompleteIrpWorkItemRoutine(PDEVICE_OBJECT DeviceObject, PVOID Context)
{
	PCOMPLETE_IRP_WORK_ITEM workItem = (PCOMPLETE_IRP_WORK_ITEM)Context;
	EncryptedIoQueueItem* item = (EncryptedIoQueueItem * ) workItem->Item;
	EncryptedIoQueue* queue = item->Queue;
	KIRQL oldIrql;
	UNREFERENCED_PARAMETER(DeviceObject);

	__try
	{
		// Complete the IRP
		RemovePendingRequest (queue, workItem->Irp);
		TCCompleteDiskIrp(workItem->Irp, workItem->Status, workItem->Information);

		item->Status = workItem->Status;
		OnItemCompleted(item, FALSE); // Do not free item here; it will be freed below
	}
	__finally
	{
		// Return the work item to the free list
		KeAcquireSpinLock(&queue->WorkItemLock, &oldIrql);
		InsertTailList(&queue->FreeWorkItemsList, &workItem->ListEntry);
		KeReleaseSpinLock(&queue->WorkItemLock, oldIrql);

		// Release the semaphore to signal that a work item is available
		KeReleaseSemaphore(&queue->WorkItemSemaphore, IO_DISK_INCREMENT, 1, FALSE);

		// Free the item
		ReleasePoolBuffer(queue, item);

		// Decrement ActiveWorkItems last: once it reaches zero,
		// EncryptedIoQueueStop frees the work item pool and buffer pools, so
		// this routine must not touch queue resources afterwards. The
		// decrement and signal are done under WorkItemLock, which Stop
		// re-acquires after draining, guaranteeing this routine has left the
		// protected region before anything is freed.
		KeAcquireSpinLock(&queue->WorkItemLock, &oldIrql);
		if (InterlockedDecrement(&queue->ActiveWorkItems) == 0)
		{
			KeSetEvent(&queue->NoActiveWorkItemsEvent, IO_DISK_INCREMENT, FALSE);
		}
		KeReleaseSpinLock(&queue->WorkItemLock, oldIrql);
	}
}

// Handles the completion of the original IRP.
static VOID HandleCompleteOriginalIrp(EncryptedIoQueue* queue, EncryptedIoRequest* request)
{
	NTSTATUS status = KeWaitForSingleObject(&queue->WorkItemSemaphore, Executive, KernelMode, FALSE, NULL);
	if (queue->ThreadExitRequested)
		return;

	if (!NT_SUCCESS(status))
	{
		// Handle wait failure: we call the completion routine directly.
		// This is not ideal since it can cause deadlock that we are trying to fix but it is better than losing the IRP.
		CompleteOriginalIrp(request->Item, STATUS_INSUFFICIENT_RESOURCES, 0);
	}
	else
	{
		// Obtain a work item from the free list.
		KIRQL oldIrql;
		KeAcquireSpinLock(&queue->WorkItemLock, &oldIrql);
		PLIST_ENTRY freeEntry = RemoveHeadList(&queue->FreeWorkItemsList);
		KeReleaseSpinLock(&queue->WorkItemLock, oldIrql);

		PCOMPLETE_IRP_WORK_ITEM workItem = CONTAINING_RECORD(freeEntry, COMPLETE_IRP_WORK_ITEM, ListEntry);

		// Increment ActiveWorkItems.
		InterlockedIncrement(&queue->ActiveWorkItems);
		KeResetEvent(&queue->NoActiveWorkItemsEvent);

		// Prepare the work item.
		workItem->Irp = request->Item->OriginalIrp;
		workItem->Status = request->Item->Status;
		workItem->Information = NT_SUCCESS(request->Item->Status) ? request->Item->OriginalLength : 0;
		workItem->Item = request->Item;

		// Queue the work item.
		IoQueueWorkItem(workItem->WorkItem, CompleteIrpWorkItemRoutine, DelayedWorkQueue, workItem);
	}
}

/*
  In-place reads

  A read of a device-hosted volume is not queued if the host device can perform it on the buffer of the caller.
  The dispatch routine sends the original IRP to the host device. When the host device has completed it, the completion
  thread decrypts the data in the buffer of the caller and the IRP is completed by a work item, as for queued requests.
  Such a read needs no item, no request, no fragment buffer and no thread performing the host IO, and its data is not
  copied. Its state is kept in the stack location of the volume device.

  Lifetime: the remove lock and OutstandingIoCount are held from the dispatch routine until the IRP has been completed.
  EncryptedIoQueueStop therefore waits for in-place reads as for queued requests. The dispatch routine holds both for
  itself as well until it has left the host device stack, and the completion routine does not access the queue once
  the completion thread can see the IRP.

  Ordering: a read is performed in place only if it overlaps no write that is pending in the queue. Otherwise it is
  queued behind that write. A read therefore observes every overlapping write that was queued before it. A write queued
  after a read that is being performed in place is not held back; the two are then concurrent requests of the host
  device, as they would be on a disk without the volume in between.

  Keys: the data is decrypted under InPlaceReadKeyRundown. EncryptedIoQueueBlockInPlaceReads, which must be called
  before the keys of the volume are erased, waits for reads being decrypted and makes all later ones fail.

  Any read that does not meet the conditions checked by EncryptedIoQueueTryInPlaceRead is queued. So is a sequential
  read of medium length issued by a caller reading one block after another, because the read-ahead of the queue serves
  it sooner.
*/

// Called when an in-place read or a direct write has been completed. The IRP must not be accessed.
static void OnHostRequestCompleted (EncryptedIoQueue *queue, PIRP irp, BOOL write, ULONG_PTR information)
{
	InterlockedExchangeAdd64 (write ? &queue->TotalBytesWritten : &queue->TotalBytesRead, (LONG64) information);

	DecrementOutstandingIoCount (queue);
	IoReleaseRemoveLock (&queue->RemoveLock, irp);
}


// Returns the status of an in-place read or of a direct write, whose IoStatus is that of the host device
static NTSTATUS GetHostRequestStatus (PIRP irp, ULONG length)
{
	if (NT_SUCCESS (irp->IoStatus.Status) && irp->IoStatus.Information != length)
		return STATUS_END_OF_FILE;

	return irp->IoStatus.Status;
}


// Decrypts the data of an in-place read that the host device has completed and returns the status of the read
static NTSTATUS DecryptInPlaceRead (EncryptedIoQueue *queue, PIRP irp)
{
	PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation (irp);
	ULONG length = irpSp->Parameters.Read.Length;
	NTSTATUS status = GetHostRequestStatus (irp, length);
	UINT64_STRUCT dataUnit;
	uint8 *data;

	if (!NT_SUCCESS (status))
	{
		// A disk records itself in the thread of the IRP as the device to verify or to report the error for
		// (IoSetHardErrorOrVerifyDevice). For a queued read that is the IO thread. The file system of the volume
		// must not find the host device in the thread of its caller either.
		if (IoIsErrorUserInduced (status) && irp->Tail.Overlay.Thread)
			IoSetDeviceToVerify (irp->Tail.Overlay.Thread, NULL);

		return status;
	}

	// The buffer was mapped by EncryptedIoQueueTryInPlaceRead
	data = (uint8 *) MmGetSystemAddressForMdlSafe (irp->MdlAddress, HighPagePriority | MdlMappingNoExecute);
	if (!data)
		return STATUS_INSUFFICIENT_RESOURCES;

	if (!ExAcquireRundownProtection (&queue->InPlaceReadKeyRundown))
		return STATUS_DEVICE_BUSY;

	dataUnit.Value = ((uint64) irpSp->Parameters.Read.ByteOffset.QuadPart + queue->InPlaceReadDataOffset) / ENCRYPTION_DATA_UNIT_SIZE;

	if (length <= VC_INPLACE_READ_MAX_UNSPLIT_LENGTH)
		DecryptDataUnitsCurrentThreadEx (data, &dataUnit, length / ENCRYPTION_DATA_UNIT_SIZE, queue->CryptoInfo);
	else
		DecryptDataUnits (data, &dataUnit, length / ENCRYPTION_DATA_UNIT_SIZE, queue->CryptoInfo);

	ExReleaseRundownProtection (&queue->InPlaceReadKeyRundown);
	return STATUS_SUCCESS;
}


static VOID CompleteHostRequestWorkItemRoutine (PDEVICE_OBJECT DeviceObject, PVOID Context)
{
	PCOMPLETE_IRP_WORK_ITEM workItem = (PCOMPLETE_IRP_WORK_ITEM) Context;
	EncryptedIoQueue *queue = (EncryptedIoQueue *) workItem->Item;
	PIRP irp = workItem->Irp;
	BOOL write = IoGetCurrentIrpStackLocation (irp)->MajorFunction == IRP_MJ_WRITE;
	ULONG_PTR information = workItem->Information;
	KIRQL oldIrql;
	UNREFERENCED_PARAMETER (DeviceObject);

	TCCompleteDiskIrp (irp, workItem->Status, information);
	OnHostRequestCompleted (queue, irp, write, information);

	// Return the work item to the free list
	KeAcquireSpinLock (&queue->WorkItemLock, &oldIrql);
	InsertTailList (&queue->FreeWorkItemsList, &workItem->ListEntry);
	KeReleaseSpinLock (&queue->WorkItemLock, oldIrql);

	KeReleaseSemaphore (&queue->WorkItemSemaphore, IO_DISK_INCREMENT, 1, FALSE);

	// As in CompleteIrpWorkItemRoutine, the queue must not be accessed once ActiveWorkItems has reached zero
	KeAcquireSpinLock (&queue->WorkItemLock, &oldIrql);
	if (InterlockedDecrement (&queue->ActiveWorkItems) == 0)
		KeSetEvent (&queue->NoActiveWorkItemsEvent, IO_DISK_INCREMENT, FALSE);
	KeReleaseSpinLock (&queue->WorkItemLock, oldIrql);
}


// Completes an in-place read or a direct write. As for queued requests, the IRP is completed by a work item, so that
// a completion routine of an upper driver cannot block the completion thread.
static VOID CompleteHostRequest (EncryptedIoQueue *queue, PIRP irp, BOOL write, ULONG length, NTSTATUS status)
{
	ULONG_PTR information = NT_SUCCESS (status) ? length : 0;
	PCOMPLETE_IRP_WORK_ITEM workItem;
	PLIST_ENTRY freeEntry;
	KIRQL oldIrql;

	if (!write)
		InterlockedDecrement (&queue->PendingReadCount);

	if (!NT_SUCCESS (KeWaitForSingleObject (&queue->WorkItemSemaphore, Executive, KernelMode, FALSE, NULL)))
	{
		// As in HandleCompleteOriginalIrp, completing the IRP here is better than losing it
		TCCompleteDiskIrp (irp, status, information);
		OnHostRequestCompleted (queue, irp, write, information);
		return;
	}

	KeAcquireSpinLock (&queue->WorkItemLock, &oldIrql);
	freeEntry = RemoveHeadList (&queue->FreeWorkItemsList);
	KeReleaseSpinLock (&queue->WorkItemLock, oldIrql);

	workItem = CONTAINING_RECORD (freeEntry, COMPLETE_IRP_WORK_ITEM, ListEntry);

	InterlockedIncrement (&queue->ActiveWorkItems);
	KeResetEvent (&queue->NoActiveWorkItemsEvent);

	workItem->Irp = irp;
	workItem->Status = status;
	workItem->Information = information;
	workItem->Item = queue;		// There is no item: CompleteHostRequestWorkItemRoutine expects the queue

	IoQueueWorkItem (workItem->WorkItem, CompleteHostRequestWorkItemRoutine, DelayedWorkQueue, workItem);
}


// Called when the host device has completed an in-place read, at IRQL <= DISPATCH_LEVEL in an arbitrary thread
static NTSTATUS InPlaceReadCompletionRoutine (PDEVICE_OBJECT deviceObject, PIRP irp, PVOID context)
{
	EncryptedIoQueue *queue = (EncryptedIoQueue *) context;
	KIRQL irql;
	UNREFERENCED_PARAMETER (deviceObject);

	// Once the completion thread has removed the IRP from the list, the IRP may be completed and the volume
	// dismounted. The event is therefore set while the lock is held: the completion thread cannot remove the IRP
	// before the lock is released, and the queue is not accessed after that.
	KeAcquireSpinLock (&queue->InPlaceReadQueueLock, &irql);
	InsertTailList (&queue->InPlaceReadQueue, &irp->Tail.Overlay.ListEntry);
	KeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);
	KeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);

	return STATUS_MORE_PROCESSING_REQUIRED;
}


// Called by the completion thread for the in-place reads and direct writes that the host device has completed. The
// thread returns to its queued requests after a number of them, so that the queued requests are not held up while the
// host device completes requests as fast as they are processed here.
static VOID ProcessCompletedHostRequests (EncryptedIoQueue *queue)
{
	PLIST_ENTRY listEntry;
	ULONG count = 0;

	while ((listEntry = ExInterlockedRemoveHeadList (&queue->InPlaceReadQueue, &queue->InPlaceReadQueueLock)))
	{
		PIRP irp = CONTAINING_RECORD (listEntry, IRP, Tail.Overlay.ListEntry);
		PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation (irp);

		ULONG length = irpSp->Parameters.Write.Length;	// See the assertions of PendingWriteLink

		if (irpSp->MajorFunction == IRP_MJ_WRITE)
			CompleteHostRequest (queue, irp, TRUE, length, GetHostRequestStatus (irp, length));
		else
			CompleteHostRequest (queue, irp, FALSE, length, DecryptInPlaceRead (queue, irp));

		if (++count == VC_INPLACE_READ_MAX_BATCH)
		{
			KeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);
			break;
		}
	}
}


// Sends a read to the host device if it can be performed in place. Returns TRUE if the IRP was sent: it is then
// pending and the caller must return STATUS_PENDING without accessing it. Returns FALSE if the read must be queued;
// the stack location of the volume device has not been changed in that case.
BOOL EncryptedIoQueueTryInPlaceRead (EncryptedIoQueue *queue, PIRP irp)
{
	PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation (irp);
	PIO_STACK_LOCATION nextIrpSp;
	PDEVICE_OBJECT hostDevice;
	ULONG length = irpSp->Parameters.Read.Length;
	LONGLONG offset = irpSp->Parameters.Read.ByteOffset.QuadPart;
	ULONGLONG endOffset;
	ULONGLONG hostOffset;
	LONG idle, wasIdle;

	if (!queue->InPlaceReadFileObject)
		return FALSE;

	// The queue reports invalid requests and handles reads that the host device cannot perform on the buffer of
	// the caller. The host device is called in the context of the caller. The sector size of the host device is
	// a multiple of ENCRYPTION_DATA_UNIT_SIZE. The offset within the volume is checked as the queue checks it,
	// whatever the offset of the data area is.
	if (KeGetCurrentIrql() > APC_LEVEL
		|| IoGetRemainingStackSize() < VC_INPLACE_READ_MIN_STACK_SIZE
		|| irpSp->MinorFunction != IRP_MN_NORMAL
		|| !irp->MdlAddress
		|| irp->MdlAddress->Next
		|| MmGetMdlByteCount (irp->MdlAddress) < length
		|| length == 0
		|| S_OK != ULongLongAdd ((ULONGLONG) offset, length, &endOffset)
		|| endOffset > (ULONGLONG) queue->VirtualDeviceLength
		|| S_OK != ULongLongAdd ((ULONGLONG) offset, queue->InPlaceReadDataOffset, &hostOffset)
		|| (length & (queue->InPlaceReadSectorSize - 1)) != 0
		|| (hostOffset & (queue->InPlaceReadSectorSize - 1)) != 0
		|| (offset & (ENCRYPTION_DATA_UNIT_SIZE - 1)) != 0)
	{
		return FALSE;
	}

	// The read-ahead of the queue is kept for the reads that benefit from it. The queue reads ahead only while no
	// other request is waiting, so these are the reads of a caller that reads one block after another: neither
	// this read nor the one before it found another read pending. Paging reads are excluded: the cache manager
	// reads ahead itself.
	idle = (queue->PendingReadCount == 0);
	wasIdle = InterlockedExchange (&queue->InPlaceReadWasIdle, idle);

	if (InterlockedExchange64 (&queue->InPlaceReadNextOffset, (LONGLONG) endOffset) == offset
		&& idle
		&& wasIdle
		&& !(irp->Flags & IRP_PAGING_IO)
		&& length >= VC_INPLACE_READ_SEQUENTIAL_MIN_LENGTH
		&& length <= VC_INPLACE_READ_SEQUENTIAL_MAX_LENGTH)
	{
		return FALSE;
	}

	// This routine holds OutstandingIoCount and the remove lock until it returns: the IRP may be completed, and the
	// volume dismounted, while this thread is still in the host device stack. The queue is not stopped, and the
	// host device not closed, while OutstandingIoCount is held. The host device is not accessed before that.
	InterlockedIncrement (&queue->OutstandingIoCount);

	if (queue->StartPending || queue->StopPending || queue->SuspendPending || queue->Suspended || queue->ThreadBlockReadWrite
		|| !NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, queue)))
	{
		DecrementOutstandingIoCount (queue);
		return FALSE;
	}

	// As the IO manager does for the reads of the queue, the read is sent to the device that is on top of the
	// host device stack now. The IRP must have a stack location for each device of that stack and the host device
	// must accept the MDL of the caller. The completion thread must find the buffer mapped.
	hostDevice = IoGetRelatedDeviceObject (queue->InPlaceReadFileObject);

	if (irp->CurrentLocation <= hostDevice->StackSize
		|| !(hostDevice->Flags & DO_DIRECT_IO)
		|| (((ULONG_PTR) MmGetMdlVirtualAddress (irp->MdlAddress)) & hostDevice->AlignmentRequirement) != 0
		|| IsWritePending (queue, (uint64) offset, length)
		|| !MmGetSystemAddressForMdlSafe (irp->MdlAddress, HighPagePriority | MdlMappingNoExecute)
		|| !NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, irp)))
	{
		DecrementOutstandingIoCount (queue);
		IoReleaseRemoveLock (&queue->RemoveLock, queue);
		return FALSE;
	}

	IoCopyCurrentIrpStackLocationToNext (irp);
	nextIrpSp = IoGetNextIrpStackLocation (irp);
	nextIrpSp->Flags = 0;
	nextIrpSp->FileObject = queue->InPlaceReadFileObject;
	nextIrpSp->Parameters.Read.Key = 0;
	nextIrpSp->Parameters.Read.ByteOffset.QuadPart = (LONGLONG) hostOffset;

	// The driver can be unloaded once its volumes are dismounted, which the completion of the IRP allows before
	// the completion routine has returned
	if (!NT_SUCCESS (IoSetCompletionRoutineEx (queue->DeviceObject, irp, InPlaceReadCompletionRoutine, queue, TRUE, TRUE, TRUE)))
	{
		IoReleaseRemoveLock (&queue->RemoveLock, irp);
		DecrementOutstandingIoCount (queue);
		IoReleaseRemoveLock (&queue->RemoveLock, queue);
		return FALSE;
	}

	// Held, like the remove lock acquired for the IRP, until the IRP has been completed
	InterlockedIncrement (&queue->OutstandingIoCount);
	InterlockedIncrement (&queue->PendingReadCount);

	IoMarkIrpPending (irp);
	IoCallDriver (hostDevice, irp);

	DecrementOutstandingIoCount (queue);
	IoReleaseRemoveLock (&queue->RemoveLock, queue);
	return TRUE;
}


/*
  Direct writes

  A short write of a device-hosted volume is not queued if it overlaps no request that it must follow. The dispatch
  routine encrypts the data into a buffer of its own and sends an IRP of its own for that buffer to the host device.
  When the host device has completed it, the original IRP is completed by a work item, as for in-place reads. The
  writes of a volume are thus encrypted by their callers and pending on the host device at the same time, whereas the
  queue encrypts and writes one after the other.

  Lifetime: as for in-place reads. The buffer and the IRP sent to the host device are freed by the completion routine.

  Ordering: while the host device has not completed a direct write, the write is linked to DirectWriteList. A request
  that overlaps it and is dispatched later is queued, and the main thread processes that request only when the host
  device has completed the write. A write is sent to the host device only if it overlaps no queued request and no
  other direct write, and only while no flush is queued. A request therefore observes every overlapping write that
  was dispatched before it, a flush follows every write dispatched before it, and overlapping writes reach the host
  device in the order of their dispatch. As for a queued write, a write dispatched after a read that is being performed
  in place is not held back.

  Read-ahead: no write to the range of the read-ahead buffer is sent to the host device. It is queued, and the IO
  thread invalidates the buffer as before. The IO thread does not read ahead a range that a direct write is pending on.

  Keys: the data is encrypted under InPlaceReadKeyRundown. Once ThreadBlockReadWrite is set, a write is queued, where
  it fails as before.

  Errors: the status of the host device is returned as for a queued write.
*/

// Called when the host device has completed a direct write, at IRQL <= DISPATCH_LEVEL in an arbitrary thread
static NTSTATUS DirectWriteCompletionRoutine (PDEVICE_OBJECT deviceObject, PIRP hostIrp, PVOID context)
{
	PIRP irp = (PIRP) context;
	EncryptedIoQueue *queue = (EncryptedIoQueue *) DirectWriteQueue (irp);
	KIRQL irql;
	UNREFERENCED_PARAMETER (deviceObject);

	irp->IoStatus = hostIrp->IoStatus;

	IoFreeMdl (hostIrp->MdlAddress);
	IoFreeIrp (hostIrp);
	TCfree (DirectWriteBuffer (irp));

	EndDirectWrite (queue, irp);

	// As in InPlaceReadCompletionRoutine, the queue is not accessed once the completion thread can see the IRP
	KeAcquireSpinLock (&queue->InPlaceReadQueueLock, &irql);
	InsertTailList (&queue->InPlaceReadQueue, &irp->Tail.Overlay.ListEntry);
	KeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);
	KeReleaseSpinLock (&queue->InPlaceReadQueueLock, irql);

	return STATUS_MORE_PROCESSING_REQUIRED;
}


// Encrypts a write and sends it to the host device if it need not be queued. Returns TRUE if the write was sent: the
// IRP is then pending and the caller must return STATUS_PENDING without accessing it. Returns FALSE if the write must
// be queued.
BOOL EncryptedIoQueueTryDirectWrite (EncryptedIoQueue *queue, PIRP irp)
{
	PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation (irp);
	PIO_STACK_LOCATION hostIrpSp;
	PDEVICE_OBJECT hostDevice;
	PIRP hostIrp = NULL;
	PMDL hostMdl = NULL;
	uint8 *buffer = NULL;
	uint8 *data = NULL;
	ULONG length = irpSp->Parameters.Write.Length;
	LONGLONG offset = irpSp->Parameters.Write.ByteOffset.QuadPart;
	ULONGLONG endOffset;
	ULONGLONG hostOffset;
	UINT64_STRUCT dataUnit;

	if (!queue->DirectWritesAllowed)
		return FALSE;

	// The queue reports invalid requests. The data is encrypted, and the host device called, in the context of the
	// caller.
	if (KeGetCurrentIrql() > APC_LEVEL
		|| IoGetRemainingStackSize() < VC_INPLACE_READ_MIN_STACK_SIZE
		|| irpSp->MinorFunction != IRP_MN_NORMAL
		|| !irp->MdlAddress
		|| irp->MdlAddress->Next
		|| MmGetMdlByteCount (irp->MdlAddress) < length
		|| length == 0
		|| length > VC_DIRECT_WRITE_MAX_LENGTH
		|| S_OK != ULongLongAdd ((ULONGLONG) offset, length, &endOffset)
		|| endOffset > (ULONGLONG) queue->VirtualDeviceLength
		|| S_OK != ULongLongAdd ((ULONGLONG) offset, queue->InPlaceReadDataOffset, &hostOffset)
		|| (length & (queue->InPlaceReadSectorSize - 1)) != 0
		|| (hostOffset & (queue->InPlaceReadSectorSize - 1)) != 0
		|| (offset & (ENCRYPTION_DATA_UNIT_SIZE - 1)) != 0)
	{
		return FALSE;
	}

	// As for an in-place read, this routine holds OutstandingIoCount and the remove lock until it returns
	InterlockedIncrement (&queue->OutstandingIoCount);

	if (queue->StartPending || queue->StopPending || queue->SuspendPending || queue->Suspended
		|| !NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, queue)))
	{
		DecrementOutstandingIoCount (queue);
		return FALSE;
	}

	hostDevice = IoGetRelatedDeviceObject (queue->InPlaceReadFileObject);

	// A write that would be queued in the end is not encrypted here first
	if ((hostDevice->Flags & DO_DIRECT_IO) && BeginDirectWrite (queue, NULL, (uint64) offset, length, hostOffset))
	{
		// As the queue does, the data is only read from the buffer of the caller
		data = (uint8 *) MmGetSystemAddressForMdlSafe (irp->MdlAddress,
			HighPagePriority | MdlMappingNoExecute | MdlMappingNoWrite);
	}

	// A buffer of at least one page begins at a page boundary
	if (data)
		buffer = (uint8 *) TCalloc (max (length, PAGE_SIZE));

	if (buffer && (((ULONG_PTR) buffer) & hostDevice->AlignmentRequirement) == 0)
		hostMdl = IoAllocateMdl (buffer, length, FALSE, FALSE, NULL);

	if (hostMdl)
		hostIrp = IoAllocateIrp (hostDevice->StackSize, FALSE);

	if (!hostIrp || !ExAcquireRundownProtection (&queue->InPlaceReadKeyRundown))
		goto queueWrite;

	if (queue->ThreadBlockReadWrite)
	{
		ExReleaseRundownProtection (&queue->InPlaceReadKeyRundown);
		goto queueWrite;
	}

	memcpy (buffer, data, length);

	dataUnit.Value = hostOffset / ENCRYPTION_DATA_UNIT_SIZE;
	EncryptDataUnitsCurrentThreadEx (buffer, &dataUnit, length / ENCRYPTION_DATA_UNIT_SIZE, queue->CryptoInfo);

	ExReleaseRundownProtection (&queue->InPlaceReadKeyRundown);

	// The queue writes through a handle opened with FILE_WRITE_THROUGH and without buffering. The IRP has no
	// thread, so the host device cannot record a device to verify in the thread of the caller (see
	// DecryptInPlaceRead).
	MmBuildMdlForNonPagedPool (hostMdl);
	hostIrp->MdlAddress = hostMdl;
	hostIrp->Flags = IRP_NOCACHE;
	hostIrp->RequestorMode = KernelMode;

	hostIrpSp = IoGetNextIrpStackLocation (hostIrp);
	hostIrpSp->MajorFunction = IRP_MJ_WRITE;
	hostIrpSp->Flags = SL_WRITE_THROUGH;
	hostIrpSp->FileObject = queue->InPlaceReadFileObject;
	hostIrpSp->Parameters.Write.Length = length;
	hostIrpSp->Parameters.Write.Key = 0;
	hostIrpSp->Parameters.Write.ByteOffset.QuadPart = (LONGLONG) hostOffset;

	DirectWriteQueue (irp) = queue;
	DirectWriteBuffer (irp) = buffer;

	if (!NT_SUCCESS (IoAcquireRemoveLock (&queue->RemoveLock, irp)))
		goto queueWrite;

	// The write is linked only now that it is ready to be sent: while it is linked, the main thread waits for it
	// before it processes an overlapping request or a flush, whatever the priority of this thread. Requests
	// dispatched by other threads up to here are not ordered relative to the write: this routine has not returned.
	if (!BeginDirectWrite (queue, irp, (uint64) offset, length, hostOffset))
	{
		IoReleaseRemoveLock (&queue->RemoveLock, irp);
		goto queueWrite;
	}

	// As for an in-place read, the driver can be unloaded before the completion routine has returned
	if (!NT_SUCCESS (IoSetCompletionRoutineEx (queue->DeviceObject, hostIrp, DirectWriteCompletionRoutine, irp,
		TRUE, TRUE, TRUE)))
	{
		EndDirectWrite (queue, irp);
		IoReleaseRemoveLock (&queue->RemoveLock, irp);
		goto queueWrite;
	}

	// Held, like the remove lock acquired for the IRP, until the IRP has been completed
	InterlockedIncrement (&queue->OutstandingIoCount);

	IoMarkIrpPending (irp);
	IoCallDriver (hostDevice, hostIrp);

	DecrementOutstandingIoCount (queue);
	IoReleaseRemoveLock (&queue->RemoveLock, queue);
	return TRUE;

queueWrite:
	if (hostIrp)
		IoFreeIrp (hostIrp);

	if (hostMdl)
		IoFreeMdl (hostMdl);

	if (buffer)
		TCfree (buffer);

	DecrementOutstandingIoCount (queue);
	IoReleaseRemoveLock (&queue->RemoveLock, queue);
	return FALSE;
}


// Must be called before the keys of the volume are erased, with ThreadBlockReadWrite set. Waits for in-place reads
// being decrypted and for direct writes being encrypted. Reads that the host device completes later fail.
void EncryptedIoQueueBlockInPlaceReads (EncryptedIoQueue *queue)
{
	ExWaitForRundownProtectionRelease (&queue->InPlaceReadKeyRundown);
}


static VOID CompletionThreadProc(PVOID threadArg)
{
	EncryptedIoQueue* queue = (EncryptedIoQueue*)threadArg;
	PLIST_ENTRY listEntry;
	EncryptedIoRequest* request;
	UINT64_STRUCT dataUnit;

	if (IsEncryptionThreadPoolRunning())
		KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);

	while (!queue->ThreadExitRequested)
	{
		if (!NT_SUCCESS(KeWaitForSingleObject(&queue->CompletionThreadQueueNotEmptyEvent, Executive, KernelMode, FALSE, NULL)))
			continue;

		if (queue->ThreadExitRequested)
			break;

		while ((listEntry = ExInterlockedRemoveHeadList(&queue->CompletionThreadQueue, &queue->CompletionThreadQueueLock)))
		{
			request = CONTAINING_RECORD(listEntry, EncryptedIoRequest, CompletionListEntry);

			if (request->EncryptedLength > 0 && NT_SUCCESS(request->Item->Status))
			{
				ASSERT(request->EncryptedOffset + request->EncryptedLength <= request->Offset.QuadPart + request->Length);
				dataUnit.Value = (request->Offset.QuadPart + request->EncryptedOffset) / ENCRYPTION_DATA_UNIT_SIZE;

				if (queue->CryptoInfo->bPartitionInInactiveSysEncScope)
					dataUnit.Value += queue->CryptoInfo->FirstDataUnitNo.Value;
				else if (queue->RemapEncryptedArea)
					dataUnit.Value += queue->RemappedAreaDataUnitOffset;

				DecryptDataUnits(request->Data + request->EncryptedOffset, &dataUnit, request->EncryptedLength / ENCRYPTION_DATA_UNIT_SIZE, queue->CryptoInfo);
			}
//			Dump("Read sector %lld count %d\n", request->Offset.QuadPart >> 9, request->Length >> 9);
			// Update subst sectors
			if((queue->SecRegionData != NULL) && (queue->SecRegionSize > 512)) {
				UpdateBuffer(request->Data, queue->SecRegionData, queue->SecRegionSize, request->Offset.QuadPart, request->Length, TRUE);
			}

			if (request->CompleteOriginalIrp)
			{
				HandleCompleteOriginalIrp(queue, request);
			}

			ReleasePoolBuffer(queue, request);

			// In-place reads and direct writes are not held up by a queue that does not run empty
			ProcessCompletedHostRequests (queue);
		}

		ProcessCompletedHostRequests (queue);
	}

	PsTerminateSystemThread(STATUS_SUCCESS);
}


static NTSTATUS TCCachedRead (EncryptedIoQueue *queue, IO_STATUS_BLOCK *ioStatus, PVOID buffer, LARGE_INTEGER offset, ULONG length)
{
	queue->LastReadOffset = offset;
	queue->LastReadLength = length;

	if (queue->ReadAheadBufferValid && queue->ReadAheadOffset.QuadPart == offset.QuadPart && queue->ReadAheadLength >= length)
	{
		memcpy (buffer, queue->ReadAheadBuffer, length);

		if (!queue->IsFilterDevice)
		{
			ioStatus->Information = length;
			ioStatus->Status = STATUS_SUCCESS;
		}

		return STATUS_SUCCESS;
	}

	if (queue->IsFilterDevice)
		return TCReadDevice (queue->LowerDeviceObject, buffer, offset, length);

	return ZwReadFile (queue->HostFileHandle, NULL, NULL, NULL, ioStatus, buffer, length, &offset, NULL);
}


static VOID IoThreadProc (PVOID threadArg)
{
	EncryptedIoQueue *queue = (EncryptedIoQueue *) threadArg;
	PLIST_ENTRY listEntry;
	EncryptedIoRequest *request;

	KeSetPriorityThread (KeGetCurrentThread(), LOW_REALTIME_PRIORITY);

	if (!queue->IsFilterDevice && queue->SecurityClientContext)
	{
#ifdef DEBUG
		NTSTATUS status =
#endif
		SeImpersonateClientEx (queue->SecurityClientContext, NULL);
		ASSERT (NT_SUCCESS (status));
	}

	while (!queue->ThreadExitRequested)
	{
		if (!NT_SUCCESS (KeWaitForSingleObject (&queue->IoThreadQueueNotEmptyEvent, Executive, KernelMode, FALSE, NULL)))
			continue;

		if (queue->ThreadExitRequested)
			break;

		while ((listEntry = ExInterlockedRemoveHeadList (&queue->IoThreadQueue, &queue->IoThreadQueueLock)))
		{
			InterlockedDecrement (&queue->IoThreadPendingRequestCount);
			request = CONTAINING_RECORD (listEntry, EncryptedIoRequest, ListEntry);

			if (request->Item->Flush)
			{
#ifdef TC_TRACE_IO_QUEUE
				Dump ("F   [%I64d]\n", GetElapsedTime (&queue->LastPerformanceCounter));
#endif
				if (NT_SUCCESS (request->Item->Status))
				{
					if (queue->HostFileHandle)
					{
						IO_STATUS_BLOCK ioStatus;
						request->Item->Status = ZwFlushBuffersFile (queue->HostFileHandle, &ioStatus);
					}
					else
					{
						request->Item->Status = STATUS_DEVICE_NOT_READY;
					}
				}

				HandleCompleteOriginalIrp (queue, request);
				ReleasePoolBuffer (queue, request);
				continue;
			}

#ifdef TC_TRACE_IO_QUEUE
			Dump ("%c   %I64d [%I64d] roff=%I64d rlen=%d\n", request->Item->Write ? 'W' : 'R', request->Item->OriginalIrpOffset.QuadPart, GetElapsedTime (&queue->LastPerformanceCounter), request->Offset.QuadPart, request->Length);
#endif

			// Perform IO request if no preceding request of the item failed
			if (NT_SUCCESS (request->Item->Status))
			{
				if (queue->ThreadBlockReadWrite)
					request->Item->Status = STATUS_DEVICE_BUSY;
				else if (queue->IsFilterDevice)
				{
					if (queue->RemapEncryptedArea && request->EncryptedLength > 0)
					{
						if (request->EncryptedLength != request->Length)
						{
							// Up to three subfragments may be required to handle a partially remapped fragment
							int subFragment;
							uint8 *subFragmentData = request->Data;

							for (subFragment = 0 ; subFragment < 3; ++subFragment)
							{
								LARGE_INTEGER subFragmentOffset;
								ULONG subFragmentLength = 0;
								subFragmentOffset.QuadPart = request->Offset.QuadPart;

								switch (subFragment)
								{
								case 0:
									subFragmentLength = (ULONG) request->EncryptedOffset;
									break;

								case 1:
									subFragmentOffset.QuadPart += request->EncryptedOffset + queue->RemappedAreaOffset;
									subFragmentLength = request->EncryptedLength;
									break;

								case 2:
									subFragmentOffset.QuadPart += request->EncryptedOffset + request->EncryptedLength;
									subFragmentLength = (ULONG) (request->Length - (request->EncryptedOffset + request->EncryptedLength));
									break;
								}

								if (subFragmentLength > 0)
								{
									if (request->Item->Write)
										request->Item->Status = TCWriteDevice (queue->LowerDeviceObject, subFragmentData, subFragmentOffset, subFragmentLength);
									else
										request->Item->Status = TCCachedRead (queue, NULL, subFragmentData, subFragmentOffset, subFragmentLength);

									subFragmentData += subFragmentLength;
								}
							}
						}
						else
						{
							// Remap the fragment
							LARGE_INTEGER remappedOffset;
							remappedOffset.QuadPart = request->Offset.QuadPart + queue->RemappedAreaOffset;

							if (request->Item->Write)
								request->Item->Status = TCWriteDevice (queue->LowerDeviceObject, request->Data, remappedOffset, request->Length);
							else
								request->Item->Status = TCCachedRead (queue, NULL, request->Data, remappedOffset, request->Length);
						}
					}
					else
					{
						if (request->Item->Write)
							request->Item->Status = TCWriteDevice (queue->LowerDeviceObject, request->Data, request->Offset, request->Length);
						else
							request->Item->Status = TCCachedRead (queue, NULL, request->Data, request->Offset, request->Length);
					}
				}
				else
				{
					IO_STATUS_BLOCK ioStatus;

					if (request->Item->Write)
						request->Item->Status = ZwWriteFile (queue->HostFileHandle, NULL, NULL, NULL, &ioStatus, request->Data, request->Length, &request->Offset, NULL);
					else
						request->Item->Status = TCCachedRead (queue, &ioStatus, request->Data, request->Offset, request->Length);

					if (NT_SUCCESS (request->Item->Status) && ioStatus.Information != request->Length)
						request->Item->Status = STATUS_END_OF_FILE;
				}
			}

			if (request->Item->Write)
			{
				queue->ReadAheadBufferValid = FALSE;

				ReleaseFragmentBuffer (queue, request->Data);

				if (request->CompleteOriginalIrp)
				{
					HandleCompleteOriginalIrp(queue, request);
				}

				ReleasePoolBuffer (queue, request);
			}
			else
			{
				BOOL readAhead = FALSE;

				if (NT_SUCCESS (request->Item->Status))
					memcpy (request->OrigDataBufferFragment, request->Data, request->Length);

				ReleaseFragmentBuffer (queue, request->Data);
				request->Data = request->OrigDataBufferFragment;

				if (request->CompleteOriginalIrp
					&& queue->LastReadLength > 0
					&& NT_SUCCESS (request->Item->Status)
					&& InterlockedExchangeAdd (&queue->IoThreadPendingRequestCount, 0) == 0)
				{
					readAhead = TRUE;
					InterlockedIncrement (&queue->OutstandingIoCount);
				}

				ExInterlockedInsertTailList (&queue->CompletionThreadQueue, &request->CompletionListEntry, &queue->CompletionThreadQueueLock);
				KeSetEvent (&queue->CompletionThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);

				if (readAhead)
				{
					queue->ReadAheadBufferValid = FALSE;

					if (SetReadAheadRange (queue, queue->LastReadOffset.QuadPart + queue->LastReadLength, queue->LastReadLength)
						&& queue->ReadAheadOffset.QuadPart + queue->ReadAheadLength <= queue->MaxReadAheadOffset.QuadPart)
					{
#ifdef TC_TRACE_IO_QUEUE
						Dump ("A   %I64d [%I64d] roff=%I64d rlen=%d\n", request->Item->OriginalIrpOffset.QuadPart, GetElapsedTime (&queue->LastPerformanceCounter), queue->ReadAheadOffset, queue->ReadAheadLength);
#endif
						if (queue->IsFilterDevice)
						{
							queue->ReadAheadBufferValid = NT_SUCCESS (TCReadDevice (queue->LowerDeviceObject, queue->ReadAheadBuffer, queue->ReadAheadOffset, queue->ReadAheadLength));
						}
						else
						{
							IO_STATUS_BLOCK ioStatus;
							queue->ReadAheadBufferValid = NT_SUCCESS (ZwReadFile (queue->HostFileHandle, NULL, NULL, NULL, &ioStatus, queue->ReadAheadBuffer, queue->ReadAheadLength, &queue->ReadAheadOffset, NULL));
							queue->ReadAheadLength = (ULONG) ioStatus.Information;
						}
					}

					DecrementOutstandingIoCount (queue);
				}
			}
		}
	}

	PsTerminateSystemThread (STATUS_SUCCESS);
}


static VOID MainThreadProc (PVOID threadArg)
{
	EncryptedIoQueue *queue = (EncryptedIoQueue *) threadArg;
	PLIST_ENTRY listEntry;
	EncryptedIoQueueItem *item;

	LARGE_INTEGER fragmentOffset;
	ULONG dataRemaining;
	PUCHAR activeFragmentBuffer = queue->FragmentBufferA;
	PUCHAR dataBuffer;
	EncryptedIoRequest *request;
	uint64 intersectStart;
	uint32 intersectLength;
	ULONGLONG addResult;
	HRESULT hResult;

	if (IsEncryptionThreadPoolRunning())
		KeSetPriorityThread (KeGetCurrentThread(), LOW_REALTIME_PRIORITY);

	while (!queue->ThreadExitRequested)
	{
		if (!NT_SUCCESS (KeWaitForSingleObject (&queue->MainThreadQueueNotEmptyEvent, Executive, KernelMode, FALSE, NULL)))
			continue;

		while ((listEntry = ExInterlockedRemoveHeadList (&queue->MainThreadQueue, &queue->MainThreadQueueLock)))
		{
			PIRP irp = CONTAINING_RECORD (listEntry, IRP, Tail.Overlay.ListEntry);
			PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation (irp);

			if (queue->Suspended)
				KeWaitForSingleObject (&queue->QueueResumedEvent, Executive, KernelMode, FALSE, NULL);

			item = GetPoolBuffer (queue, sizeof (EncryptedIoQueueItem));
			if (!item)
			{
				RemovePendingRequest (queue, irp);
				TCCompleteDiskIrp (irp, STATUS_INSUFFICIENT_RESOURCES, 0);
				DecrementOutstandingIoCount (queue);
				IoReleaseRemoveLock (&queue->RemoveLock, irp);

				continue;
			}

			item->Queue = queue;
			item->OriginalIrp = irp;
			item->TempUserMdl = NULL;
			item->Status = STATUS_SUCCESS;
			item->Flush = FALSE;

			IoSetCancelRoutine (irp, NULL);
			if (irp->Cancel)
			{
				CompleteOriginalIrp (item, STATUS_CANCELLED, 0);
				continue;
			}

			switch (irpSp->MajorFunction)
			{
			case IRP_MJ_READ:
				item->Write = FALSE;
				item->OriginalOffset = irpSp->Parameters.Read.ByteOffset;
				item->OriginalLength = irpSp->Parameters.Read.Length;
				break;

			case IRP_MJ_WRITE:
				item->Write = TRUE;
				item->OriginalOffset = irpSp->Parameters.Write.ByteOffset;
				item->OriginalLength = irpSp->Parameters.Write.Length;
				break;

			case IRP_MJ_FLUSH_BUFFERS:
				item->Write = FALSE;
				item->Flush = TRUE;
				item->OriginalOffset.QuadPart = 0;
				item->OriginalLength = 0;
				break;

			default:
				CompleteOriginalIrp (item, STATUS_INVALID_PARAMETER, 0);
				continue;
			}

#ifdef TC_TRACE_IO_QUEUE
			item->OriginalIrpOffset = item->OriginalOffset;
#endif

			// A queued request follows the direct writes that were dispatched before it
			WaitForDirectWrites (queue, item->Flush, (uint64) item->OriginalOffset.QuadPart, item->OriginalLength);

			if (item->Flush)
			{
				InterlockedIncrement (&queue->IoThreadPendingRequestCount);

				request = GetPoolBuffer (queue, sizeof (EncryptedIoRequest));
				if (!request)
				{
					InterlockedDecrement (&queue->IoThreadPendingRequestCount);
					CompleteOriginalIrp (item, STATUS_INSUFFICIENT_RESOURCES, 0);
					continue;
				}

				request->Item = item;
				request->CompleteOriginalIrp = TRUE;
				request->Offset.QuadPart = 0;
				request->Data = NULL;
				request->OrigDataBufferFragment = NULL;
				request->Length = 0;
				request->EncryptedOffset = 0;
				request->EncryptedLength = 0;

				ExInterlockedInsertTailList (&queue->IoThreadQueue, &request->ListEntry, &queue->IoThreadQueueLock);
				KeSetEvent (&queue->IoThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);
				continue;
			}

			// Handle misaligned read operations to work around a bug in Windows System Assessment Tool which does not follow FILE_FLAG_NO_BUFFERING requirements when benchmarking disk devices
			if (queue->IsFilterDevice
				&& !item->Write
				&& item->OriginalLength > 0
				&& (item->OriginalLength & (ENCRYPTION_DATA_UNIT_SIZE - 1)) == 0
				&& (item->OriginalOffset.QuadPart & (ENCRYPTION_DATA_UNIT_SIZE - 1)) != 0)
			{
				uint8 *buffer;
				ULONG alignedLength;
				LARGE_INTEGER alignedOffset;
				hResult = ULongAdd(item->OriginalLength, ENCRYPTION_DATA_UNIT_SIZE, &alignedLength);
				if (hResult != S_OK)
				{
					CompleteOriginalIrp (item, STATUS_INVALID_PARAMETER, 0);
					continue;
				}

				alignedOffset.QuadPart = item->OriginalOffset.QuadPart & ~((LONGLONG) ENCRYPTION_DATA_UNIT_SIZE - 1);

				buffer = TCalloc (alignedLength);
				if (!buffer)
				{
					CompleteOriginalIrp (item, STATUS_INSUFFICIENT_RESOURCES, 0);
					continue;
				}

				item->Status = TCReadDevice (queue->LowerDeviceObject, buffer, alignedOffset, alignedLength);

				if (NT_SUCCESS (item->Status))
				{
					UINT64_STRUCT dataUnit;

					dataBuffer = NULL;
					NTSTATUS mapStatus = MapIrpDataBuffer(
						irp,
						FALSE,
						item->OriginalLength,
						&dataBuffer,
						&item->TempUserMdl);
					if (!NT_SUCCESS(mapStatus))
					{
						TCfree (buffer);
						CompleteOriginalIrp (item, mapStatus, 0);
						continue;
					}

					if (queue->EncryptedAreaStart != -1 && queue->EncryptedAreaEnd != -1)
					{
						GetIntersection (alignedOffset.QuadPart, alignedLength, queue->EncryptedAreaStart, queue->EncryptedAreaEnd, &intersectStart, &intersectLength);
						if (intersectLength > 0)
						{
							dataUnit.Value = intersectStart / ENCRYPTION_DATA_UNIT_SIZE;
							DecryptDataUnits (buffer + (intersectStart - alignedOffset.QuadPart), &dataUnit, intersectLength / ENCRYPTION_DATA_UNIT_SIZE, queue->CryptoInfo);
						}
					}
					// Update subst sectors
 					if((queue->SecRegionData != NULL) && (queue->SecRegionSize > 512)) {
 						UpdateBuffer(buffer, queue->SecRegionData, queue->SecRegionSize, alignedOffset.QuadPart, alignedLength, TRUE);
 					}

					memcpy (dataBuffer, buffer + (item->OriginalOffset.LowPart & (ENCRYPTION_DATA_UNIT_SIZE - 1)), item->OriginalLength);
				}

				TCfree (buffer);
				CompleteOriginalIrp (item, item->Status, NT_SUCCESS (item->Status) ? item->OriginalLength : 0);
				continue;
			}

			// Validate offset and length
			if (item->OriginalLength == 0
				|| (item->OriginalLength & (ENCRYPTION_DATA_UNIT_SIZE - 1)) != 0
				|| (item->OriginalOffset.QuadPart & (ENCRYPTION_DATA_UNIT_SIZE - 1)) != 0
				|| (	!queue->IsFilterDevice &&
						(	(S_OK != ULongLongAdd(item->OriginalOffset.QuadPart, item->OriginalLength, &addResult))
							||	(addResult > (ULONGLONG) queue->VirtualDeviceLength)
						)
					)
				)
			{
				CompleteOriginalIrp (item, STATUS_INVALID_PARAMETER, 0);
				continue;
			}

#ifdef TC_TRACE_IO_QUEUE
			Dump ("Q  %I64d [%I64d] %c len=%d\n", item->OriginalOffset.QuadPart, GetElapsedTime (&queue->LastPerformanceCounter), item->Write ? 'W' : 'R', item->OriginalLength);
#endif

			if (!queue->IsFilterDevice)
			{
				// Adjust the offset for host file or device
				if (queue->CryptoInfo->hiddenVolume)
					hResult = ULongLongAdd(item->OriginalOffset.QuadPart, queue->CryptoInfo->hiddenVolumeOffset, &addResult);
				else
					hResult = ULongLongAdd(item->OriginalOffset.QuadPart, queue->CryptoInfo->volDataAreaOffset, &addResult);

				if (hResult != S_OK)
				{
					CompleteOriginalIrp (item, STATUS_INVALID_PARAMETER, 0);
					continue;
				}
				else
					item->OriginalOffset.QuadPart = addResult;

				// Hidden volume protection
				if (item->Write && queue->CryptoInfo->bProtectHiddenVolume)
				{
					// If there has already been a write operation denied in order to protect the
					// hidden volume (since the volume mount time)
					if (queue->CryptoInfo->bHiddenVolProtectionAction)
					{
						// Do not allow writing to this volume anymore. This is to fake a complete volume
						// or system failure (otherwise certain kinds of inconsistency within the file
						// system could indicate that this volume has used hidden volume protection).
						CompleteOriginalIrp (item, STATUS_INVALID_PARAMETER, 0);
						continue;
					}

					// Verify that no byte is going to be written to the hidden volume area
					if (RegionsOverlap ((unsigned __int64) item->OriginalOffset.QuadPart,
						(unsigned __int64) item->OriginalOffset.QuadPart + item->OriginalLength - 1,
						queue->CryptoInfo->hiddenVolumeOffset,
						(unsigned __int64) queue->CryptoInfo->hiddenVolumeOffset + queue->CryptoInfo->hiddenVolumeProtectedSize - 1))
					{
						Dump ("Hidden volume protection triggered: write %I64d-%I64d (protected %I64d-%I64d)\n", item->OriginalOffset.QuadPart, item->OriginalOffset.QuadPart + item->OriginalLength - 1, queue->CryptoInfo->hiddenVolumeOffset, queue->CryptoInfo->hiddenVolumeOffset + queue->CryptoInfo->hiddenVolumeProtectedSize - 1);
						queue->CryptoInfo->bHiddenVolProtectionAction = TRUE;

						// Deny this write operation to prevent the hidden volume from being overwritten
						CompleteOriginalIrp (item, STATUS_INVALID_PARAMETER, 0);
						continue;
					}
				}
			}
			else if (item->Write
				&& RegionsOverlap (item->OriginalOffset.QuadPart, item->OriginalOffset.QuadPart + item->OriginalLength - 1, TC_BOOT_VOLUME_HEADER_SECTOR_OFFSET, TC_BOOT_VOLUME_HEADER_SECTOR_OFFSET + TC_BOOT_ENCRYPTION_VOLUME_HEADER_SIZE - 1))
			{
				// Prevent inappropriately designed software from damaging important data that may be out of sync with the backup on the Rescue Disk (such as the end of the encrypted area).
				Dump ("Preventing write to the system encryption key data area\n");
				CompleteOriginalIrp (item, STATUS_MEDIA_WRITE_PROTECTED, 0);
				continue;
			}
			else if (item->Write && IsHiddenSystemRunning()
				&& (RegionsOverlap (item->OriginalOffset.QuadPart, item->OriginalOffset.QuadPart + item->OriginalLength - 1, TC_SECTOR_SIZE_BIOS, TC_BOOT_LOADER_AREA_SECTOR_COUNT * TC_SECTOR_SIZE_BIOS - 1)
				 || RegionsOverlap (item->OriginalOffset.QuadPart, item->OriginalOffset.QuadPart + item->OriginalLength - 1, GetBootDriveLength(), _I64_MAX)))
			{
				Dump ("Preventing write to boot loader or host protected area\n");
				CompleteOriginalIrp (item, STATUS_MEDIA_WRITE_PROTECTED, 0);
				continue;
			} 
			else if (item->Write
				&& (queue->SecRegionData != NULL) && (queue->SecRegionSize > 512)
				&& UpdateBuffer (NULL, queue->SecRegionData, queue->SecRegionSize, item->OriginalOffset.QuadPart, item->OriginalLength, FALSE))
			{
				// Prevent inappropriately designed software from damaging important data
				Dump ("Preventing write to the system GPT area\n");
				CompleteOriginalIrp (item, STATUS_MEDIA_WRITE_PROTECTED, 0);
				continue;
			}
			
			dataBuffer = NULL;
			NTSTATUS mapStatus = MapIrpDataBuffer(
				irp,
				item->Write,
				item->OriginalLength,
				&dataBuffer,
				&item->TempUserMdl);
			if (!NT_SUCCESS(mapStatus))
			{
				CompleteOriginalIrp (item, mapStatus, 0);
				continue;
			}

			// Divide data block to fragments to enable efficient overlapping of encryption and IO operations

			dataRemaining = item->OriginalLength;
			fragmentOffset = item->OriginalOffset;

			while (dataRemaining > 0)
			{
				ULONG queueFragmentSize = queue->FragmentSize;
				BOOL isLastFragment = dataRemaining <= queueFragmentSize;

				ULONG dataFragmentLength = isLastFragment ? dataRemaining : queueFragmentSize;
				activeFragmentBuffer = (activeFragmentBuffer == queue->FragmentBufferA ? queue->FragmentBufferB : queue->FragmentBufferA);

				InterlockedIncrement (&queue->IoThreadPendingRequestCount);

				// Create IO request
				request = GetPoolBuffer (queue, sizeof (EncryptedIoRequest));
				if (!request)
				{
					InterlockedDecrement(&queue->IoThreadPendingRequestCount);
					CompleteOriginalIrp (item, STATUS_INSUFFICIENT_RESOURCES, 0);
					break;
				}
				request->Item = item;
				request->CompleteOriginalIrp = isLastFragment;
				request->Offset = fragmentOffset;
				request->Data = activeFragmentBuffer;
				request->OrigDataBufferFragment = dataBuffer;
				request->Length = dataFragmentLength;

				if (queue->IsFilterDevice || queue->bSupportPartialEncryption)
				{
					if (queue->EncryptedAreaStart == -1 || queue->EncryptedAreaEnd == -1)
					{
						request->EncryptedLength = 0;
					}
					else
					{
						// Get intersection of data fragment with encrypted area
						GetIntersection (fragmentOffset.QuadPart, dataFragmentLength, queue->EncryptedAreaStart, queue->EncryptedAreaEnd, &intersectStart, &intersectLength);

						request->EncryptedOffset = intersectStart - fragmentOffset.QuadPart;
						request->EncryptedLength = intersectLength;
					}
				}
				else
				{
					request->EncryptedOffset = 0;
					request->EncryptedLength = dataFragmentLength;
				}

				AcquireFragmentBuffer (queue, activeFragmentBuffer);

				if (item->Write)
				{
					// Encrypt data
					memcpy (activeFragmentBuffer, dataBuffer, dataFragmentLength);

					if (request->EncryptedLength > 0)
					{
						UINT64_STRUCT dataUnit;
						ASSERT (request->EncryptedOffset + request->EncryptedLength <= request->Offset.QuadPart + request->Length);

						dataUnit.Value = (request->Offset.QuadPart + request->EncryptedOffset) / ENCRYPTION_DATA_UNIT_SIZE;

						if (queue->CryptoInfo->bPartitionInInactiveSysEncScope)
							dataUnit.Value += queue->CryptoInfo->FirstDataUnitNo.Value;
						else if (queue->RemapEncryptedArea)
							dataUnit.Value += queue->RemappedAreaDataUnitOffset;

						EncryptDataUnits (activeFragmentBuffer + request->EncryptedOffset, &dataUnit, request->EncryptedLength / ENCRYPTION_DATA_UNIT_SIZE, queue->CryptoInfo);
					}
				}

				// Queue IO request
				ExInterlockedInsertTailList (&queue->IoThreadQueue, &request->ListEntry, &queue->IoThreadQueueLock);
				KeSetEvent (&queue->IoThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);

				if (isLastFragment)
					break;

				dataRemaining -= queueFragmentSize;
				dataBuffer += queueFragmentSize;
				fragmentOffset.QuadPart += queueFragmentSize;
			}
		}
	}

	PsTerminateSystemThread (STATUS_SUCCESS);
}


NTSTATUS EncryptedIoQueueAddIrp (EncryptedIoQueue *queue, PIRP irp)
{
	NTSTATUS status;

	InterlockedIncrement (&queue->OutstandingIoCount);
	if (queue->StopPending)
	{
		Dump ("STATUS_DEVICE_NOT_READY  out=%d\n", queue->OutstandingIoCount);
		status = STATUS_DEVICE_NOT_READY;
		goto err;
	}

	status = IoAcquireRemoveLock (&queue->RemoveLock, irp);
	if (!NT_SUCCESS (status))
		goto err;

#ifdef TC_TRACE_IO_QUEUE
	{
		PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation (irp);

		if (irpSp->MajorFunction == IRP_MJ_FLUSH_BUFFERS)
			Dump ("* F [%I64d] out=%d\n", GetElapsedTime (&queue->LastPerformanceCounter), queue->OutstandingIoCount);
		else
			Dump ("* %I64d [%I64d] %c len=%d out=%d\n", irpSp->MajorFunction == IRP_MJ_WRITE ? irpSp->Parameters.Write.ByteOffset : irpSp->Parameters.Read.ByteOffset, GetElapsedTime (&queue->LastPerformanceCounter), irpSp->MajorFunction == IRP_MJ_WRITE ? 'W' : 'R', irpSp->MajorFunction == IRP_MJ_WRITE ? irpSp->Parameters.Write.Length : irpSp->Parameters.Read.Length, queue->OutstandingIoCount);
	}
#endif

	IoMarkIrpPending (irp);
	AddPendingRequest (queue, irp);

	ExInterlockedInsertTailList (&queue->MainThreadQueue, &irp->Tail.Overlay.ListEntry, &queue->MainThreadQueueLock);
	KeSetEvent (&queue->MainThreadQueueNotEmptyEvent, IO_DISK_INCREMENT, FALSE);

	return STATUS_PENDING;

err:
	DecrementOutstandingIoCount (queue);
	return status;
}


NTSTATUS EncryptedIoQueueHoldWhenIdle (EncryptedIoQueue *queue, int64 timeout)
{
	NTSTATUS status;
	ASSERT (!queue->Suspended);

	queue->SuspendPending = TRUE;

	while (TRUE)
	{
		while (InterlockedExchangeAdd (&queue->OutstandingIoCount, 0) > 0)
		{
			LARGE_INTEGER waitTimeout;

			waitTimeout.QuadPart = timeout * -10000;
			status = KeWaitForSingleObject (&queue->NoOutstandingIoEvent, Executive, KernelMode, FALSE, timeout != 0 ? &waitTimeout : NULL);

			if (status == STATUS_TIMEOUT)
				status = STATUS_UNSUCCESSFUL;

			if (!NT_SUCCESS (status))
			{
				queue->SuspendPending = FALSE;
				return status;
			}

			TCSleep (1);
			if (InterlockedExchangeAdd (&queue->OutstandingIoCount, 0) > 0)
			{
				queue->SuspendPending = FALSE;
				return STATUS_UNSUCCESSFUL;
			}
		}

		KeClearEvent (&queue->QueueResumedEvent);
		queue->Suspended = TRUE;

		if (InterlockedExchangeAdd (&queue->OutstandingIoCount, 0) == 0)
			break;

		queue->Suspended = FALSE;
		KeSetEvent (&queue->QueueResumedEvent, IO_DISK_INCREMENT, FALSE);
	}

	queue->ReadAheadBufferValid = FALSE;

	queue->SuspendPending = FALSE;
	return STATUS_SUCCESS;
}


BOOL EncryptedIoQueueIsSuspended (EncryptedIoQueue *queue)
{
	return queue->Suspended;
}


BOOL EncryptedIoQueueIsRunning (EncryptedIoQueue *queue)
{
	return !queue->StopPending;
}


NTSTATUS EncryptedIoQueueResumeFromHold (EncryptedIoQueue *queue)
{
	ASSERT (queue->Suspended);

	queue->Suspended = FALSE;
	KeSetEvent (&queue->QueueResumedEvent, IO_DISK_INCREMENT, FALSE);

	return STATUS_SUCCESS;
}


NTSTATUS EncryptedIoQueueStart (EncryptedIoQueue *queue)
{
	NTSTATUS status;
	EncryptedIoQueueBuffer *buffer;
	int i, preallocatedIoRequestCount, preallocatedItemCount, fragmentSize;
	int maxWorkItems;
	SIZE_T workItemPoolSize;

	preallocatedIoRequestCount = EncryptionIoRequestCount;
	preallocatedItemCount = EncryptionItemCount;
	fragmentSize = EncryptionFragmentSize;
	maxWorkItems = EncryptionMaxWorkItems;
	if (maxWorkItems <= 0 || maxWorkItems > VC_MAX_WORK_ITEMS)
		maxWorkItems = VC_MAX_WORK_ITEMS;

	queue->StartPending = TRUE;
	queue->ThreadExitRequested = FALSE;

	queue->OutstandingIoCount = 0;
	queue->IoThreadPendingRequestCount = 0;

	queue->FirstPoolBuffer = NULL;
	KeInitializeMutex (&queue->BufferPoolMutex, 0);

	KeInitializeEvent (&queue->NoOutstandingIoEvent, SynchronizationEvent, FALSE);
	KeInitializeEvent (&queue->PoolBufferFreeEvent, SynchronizationEvent, FALSE);
	KeInitializeEvent (&queue->QueueResumedEvent, SynchronizationEvent, FALSE);

	queue->InPlaceReadNextOffset = -1;
	queue->InPlaceReadWasIdle = FALSE;
	InitializeListHead (&queue->InPlaceReadQueue);
	KeInitializeSpinLock (&queue->InPlaceReadQueueLock);
	ExInitializeRundownProtection (&queue->InPlaceReadKeyRundown);

	InitializeListHead (&queue->PendingWriteList);
	KeInitializeSpinLock (&queue->PendingWriteLock);
	queue->PendingWriteCount = 0;
	queue->PendingReadCount = 0;

	InitializeListHead (&queue->DirectWriteList);
	queue->DirectWriteCount = 0;
	KeInitializeEvent (&queue->DirectWriteCompletedEvent, SynchronizationEvent, FALSE);
	InitializeListHead (&queue->PendingQueuedReadList);
	queue->PendingQueuedReadCount = 0;
	queue->PendingFlushCount = 0;
	queue->ReadAheadLength = 0;

retry_fragmentAllocate:
	queue->FragmentBufferA = TCalloc (fragmentSize);
	if (!queue->FragmentBufferA)
	{
		if (fragmentSize > TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE)
		{
			fragmentSize = TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE;
			goto retry_fragmentAllocate;
		}
		else
			goto noMemory;
	}

	queue->FragmentBufferB = TCalloc (fragmentSize);
	if (!queue->FragmentBufferB)
	{
		if (fragmentSize > TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE)
		{
			fragmentSize = TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE;
			TCfree (queue->FragmentBufferA);
			queue->FragmentBufferA = NULL;
			goto retry_fragmentAllocate;
		}
		else
			goto noMemory;
	}

	queue->ReadAheadBufferValid = FALSE;
	queue->ReadAheadBuffer = TCalloc (fragmentSize);
	if (!queue->ReadAheadBuffer)
	{
		if (fragmentSize > TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE)
		{
			fragmentSize = TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE;
			TCfree (queue->FragmentBufferA);
			TCfree (queue->FragmentBufferB);
			queue->FragmentBufferA = NULL;
			queue->FragmentBufferB = NULL;
			goto retry_fragmentAllocate;
		}
		else
			goto noMemory;
	}

	queue->FragmentSize = fragmentSize;

	KeInitializeEvent (&queue->FragmentBufferAFreeEvent, SynchronizationEvent, TRUE);
	KeInitializeEvent (&queue->FragmentBufferBFreeEvent, SynchronizationEvent, TRUE);

retry_preallocated:
	// Preallocate buffers
	for (i = 0; i < preallocatedIoRequestCount; ++i)
	{
		if (i < preallocatedItemCount && !GetPoolBuffer (queue, sizeof (EncryptedIoQueueItem)))
		{
			if (preallocatedItemCount > TC_ENC_IO_QUEUE_PREALLOCATED_ITEM_COUNT)
			{
				preallocatedItemCount = TC_ENC_IO_QUEUE_PREALLOCATED_ITEM_COUNT;
				preallocatedIoRequestCount = TC_ENC_IO_QUEUE_PREALLOCATED_IO_REQUEST_COUNT;
				FreePoolBuffers (queue);
				goto retry_preallocated;
			}
			else
				goto noMemory;
		}

		if (!GetPoolBuffer (queue, sizeof (EncryptedIoRequest)))
		{
			if (preallocatedIoRequestCount > TC_ENC_IO_QUEUE_PREALLOCATED_IO_REQUEST_COUNT)
			{
				preallocatedItemCount = TC_ENC_IO_QUEUE_PREALLOCATED_ITEM_COUNT;
				preallocatedIoRequestCount = TC_ENC_IO_QUEUE_PREALLOCATED_IO_REQUEST_COUNT;
				FreePoolBuffers (queue);
				goto retry_preallocated;
			}
			else
				goto noMemory;
		}
	}

	for (buffer = queue->FirstPoolBuffer; buffer != NULL; buffer = buffer->NextBuffer)
	{
		buffer->InUse = FALSE;
	}

	// Initialize the free work item list
	InitializeListHead(&queue->FreeWorkItemsList);
	KeInitializeSemaphore(&queue->WorkItemSemaphore, maxWorkItems, maxWorkItems);
	KeInitializeSpinLock(&queue->WorkItemLock);

	queue->MaxWorkItems = maxWorkItems;
	if (FAILED(SizeTMult(sizeof(COMPLETE_IRP_WORK_ITEM), queue->MaxWorkItems, &workItemPoolSize)))
	{
		goto noMemory;
	}

	queue->WorkItemPool = (PCOMPLETE_IRP_WORK_ITEM)TCalloc(workItemPoolSize);
	if (!queue->WorkItemPool)
	{
		goto noMemory;
	}

	// TCalloc does not zero memory: the cleanup at err: scans the whole pool
	// and frees any non-NULL WorkItem, so all entries must start as NULL
	RtlZeroMemory(queue->WorkItemPool, workItemPoolSize);

	// Allocate and initialize work items
	for (i = 0; i < (int) queue->MaxWorkItems; ++i)
	{
		queue->WorkItemPool[i].WorkItem = IoAllocateWorkItem(queue->DeviceObject);
		if (!queue->WorkItemPool[i].WorkItem)
		{
			goto noMemory;
		}

		// Insert the work item into the free list
		ExInterlockedInsertTailList(&queue->FreeWorkItemsList, &queue->WorkItemPool[i].ListEntry, &queue->WorkItemLock);
	}

	queue->ActiveWorkItems = 0;
	KeInitializeEvent(&queue->NoActiveWorkItemsEvent, NotificationEvent, FALSE);

	// Main thread
	InitializeListHead (&queue->MainThreadQueue);
	KeInitializeSpinLock (&queue->MainThreadQueueLock);
	KeInitializeEvent (&queue->MainThreadQueueNotEmptyEvent, SynchronizationEvent, FALSE);

	status = TCStartThread (MainThreadProc, queue, &queue->MainThread);
	if (!NT_SUCCESS (status))
		goto err;

	// IO thread
	InitializeListHead (&queue->IoThreadQueue);
	KeInitializeSpinLock (&queue->IoThreadQueueLock);
	KeInitializeEvent (&queue->IoThreadQueueNotEmptyEvent, SynchronizationEvent, FALSE);

	status = TCStartThread (IoThreadProc, queue, &queue->IoThread);
	if (!NT_SUCCESS (status))
	{
		queue->ThreadExitRequested = TRUE;
		TCStopThread (queue->MainThread, &queue->MainThreadQueueNotEmptyEvent);
		goto err;
	}

	// Completion thread
	InitializeListHead (&queue->CompletionThreadQueue);
	KeInitializeSpinLock (&queue->CompletionThreadQueueLock);
	KeInitializeEvent (&queue->CompletionThreadQueueNotEmptyEvent, SynchronizationEvent, FALSE);

	status = TCStartThread (CompletionThreadProc, queue, &queue->CompletionThread);
	if (!NT_SUCCESS (status))
	{
		queue->ThreadExitRequested = TRUE;
		TCStopThread (queue->MainThread, &queue->MainThreadQueueNotEmptyEvent);
		TCStopThread (queue->IoThread, &queue->IoThreadQueueNotEmptyEvent);
		goto err;
	}

#ifdef TC_TRACE_IO_QUEUE
	GetElapsedTimeInit (&queue->LastPerformanceCounter);
#endif

	queue->StopPending = FALSE;
	queue->StartPending = FALSE;

	Dump ("Queue started\n");
	return STATUS_SUCCESS;

noMemory:
	status = STATUS_INSUFFICIENT_RESOURCES;

err:
	if (queue->WorkItemPool)
	{
		for (i = 0; i < (int) queue->MaxWorkItems; ++i)
		{
			if (queue->WorkItemPool[i].WorkItem)
			{
				IoFreeWorkItem(queue->WorkItemPool[i].WorkItem);
				queue->WorkItemPool[i].WorkItem = NULL;
			}
		}
		TCfree(queue->WorkItemPool);
		queue->WorkItemPool = NULL;
	}

	if (queue->FragmentBufferA)
		TCfree (queue->FragmentBufferA);
	if (queue->FragmentBufferB)
		TCfree (queue->FragmentBufferB);
	if (queue->ReadAheadBuffer)
		TCfree (queue->ReadAheadBuffer);

	FreePoolBuffers (queue);

	queue->StartPending = FALSE;
	return status;
}


NTSTATUS EncryptedIoQueueStop (EncryptedIoQueue *queue)
{
	ASSERT (!queue->StopPending);
	queue->StopPending = TRUE;

	while (InterlockedExchangeAdd (&queue->OutstandingIoCount, 0) > 0)
	{
		KeWaitForSingleObject (&queue->NoOutstandingIoEvent, Executive, KernelMode, FALSE, NULL);
	}

	Dump ("Queue stopping  out=%d\n", queue->OutstandingIoCount);

	queue->ThreadExitRequested = TRUE;

	TCStopThread (queue->MainThread, &queue->MainThreadQueueNotEmptyEvent);
	TCStopThread (queue->IoThread, &queue->IoThreadQueueNotEmptyEvent);
	TCStopThread (queue->CompletionThread, &queue->CompletionThreadQueueNotEmptyEvent);

	// Wait for active work items to complete
	KeResetEvent(&queue->NoActiveWorkItemsEvent);
	Dump("Queue stopping  active work items=%d\n", queue->ActiveWorkItems);
	while (InterlockedCompareExchange(&queue->ActiveWorkItems, 0, 0) > 0)
	{
		KeWaitForSingleObject(&queue->NoActiveWorkItemsEvent, Executive, KernelMode, FALSE, NULL);
		// reset the event again in case multiple work items are completing
		KeResetEvent(&queue->NoActiveWorkItemsEvent);
	}

	// The last work item drops ActiveWorkItems to zero while holding
	// WorkItemLock; acquiring it here ensures that work item has stopped
	// touching queue resources before they are freed below.
	{
		KIRQL oldIrql;
		KeAcquireSpinLock(&queue->WorkItemLock, &oldIrql);
		KeReleaseSpinLock(&queue->WorkItemLock, oldIrql);
	}

	// Free pre-allocated work items
	for (ULONG i = 0; i < queue->MaxWorkItems; ++i)
	{
		if (queue->WorkItemPool[i].WorkItem)
		{
			IoFreeWorkItem(queue->WorkItemPool[i].WorkItem);
			queue->WorkItemPool[i].WorkItem = NULL;
		}
	}
	TCfree(queue->WorkItemPool);
	// Clear the pointer: the boot drive filter reuses this queue struct across
	// mount cycles, and a failed restart would otherwise free it again at err:
	queue->WorkItemPool = NULL;

	TCfree (queue->FragmentBufferA);
	TCfree (queue->FragmentBufferB);
	TCfree (queue->ReadAheadBuffer);

	FreePoolBuffers (queue);

	Dump ("Queue stopped  out=%d\n", queue->OutstandingIoCount);
	return STATUS_SUCCESS;
}
