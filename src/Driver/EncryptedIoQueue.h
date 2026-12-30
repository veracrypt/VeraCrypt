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

#ifndef TC_HEADER_DRIVER_ENCRYPTED_IO_QUEUE
#define TC_HEADER_DRIVER_ENCRYPTED_IO_QUEUE

#include "TCdefs.h"
#include "Apidrvr.h"

#if 0
#	define TC_TRACE_IO_QUEUE
#endif

#define TC_ENC_IO_QUEUE_MAX_FRAGMENT_SIZE (256 * 1024)

#define TC_ENC_IO_QUEUE_PREALLOCATED_ITEM_COUNT 8
#define TC_ENC_IO_QUEUE_PREALLOCATED_IO_REQUEST_COUNT 16
#define TC_ENC_IO_QUEUE_PREALLOCATED_IO_REQUEST_MAX_COUNT 8192

#define VC_MAX_WORK_ITEMS 1024 

// A read is queued without examining the pending writes if more than this number of writes is pending
#define VC_INPLACE_READ_MAX_PENDING_WRITES 32

// A read is queued if the calling thread has less than this amount of kernel stack left for the host device stack
#define VC_INPLACE_READ_MIN_STACK_SIZE (8 * 1024)

// A sequential read of a length in this range is queued if it is issued by a caller reading one block after another:
// the queue then reads ahead and serves such a read sooner than the host device does
#define VC_INPLACE_READ_SEQUENTIAL_MIN_LENGTH (32 * 1024)
#define VC_INPLACE_READ_SEQUENTIAL_MAX_LENGTH (128 * 1024)

// An in-place read up to this length is decrypted by the completion thread itself. Passing so little data to the
// encryption thread pool takes longer than decrypting it.
#define VC_INPLACE_READ_MAX_UNSPLIT_LENGTH (16 * 1024)

// The completion thread completes this number of in-place reads and direct writes before it serves the queued
// requests again
#define VC_INPLACE_READ_MAX_BATCH 16

// A longer write is queued: the queue encrypts it with the encryption thread pool while the host device writes
#define VC_DIRECT_WRITE_MAX_LENGTH (64 * 1024)

// A write is queued while this number of direct writes has not been completed by the host device. It bounds the
// memory of their buffers and the list that is examined for every request.
#define VC_DIRECT_WRITE_MAX_IN_FLIGHT 32

// A write is queued without examining the queued requests if more than this number of reads or of writes is queued
#define VC_DIRECT_WRITE_MAX_QUEUED_REQUESTS 32

typedef struct EncryptedIoQueueBufferStruct
{
	struct EncryptedIoQueueBufferStruct *NextBuffer;

	void *Address;
	ULONG Size;
	BOOL InUse;

} EncryptedIoQueueBuffer;

typedef struct _COMPLETE_IRP_WORK_ITEM
{
	PIO_WORKITEM WorkItem;
	PIRP Irp;
	NTSTATUS Status;
	ULONG_PTR Information;
	void* Item;
	LIST_ENTRY ListEntry; // For managing free work items
} COMPLETE_IRP_WORK_ITEM, * PCOMPLETE_IRP_WORK_ITEM;

typedef struct
{
	PDEVICE_OBJECT DeviceObject;

	KMUTEX BufferPoolMutex;
	EncryptedIoQueueBuffer *FirstPoolBuffer;

	CRYPTO_INFO *CryptoInfo;

	// File-handle-based IO
	HANDLE HostFileHandle;
	BOOL bSupportPartialEncryption;
	int64 VirtualDeviceLength;
	SECURITY_CLIENT_CONTEXT *SecurityClientContext;

	// In-place reads of a device-hosted volume
	PFILE_OBJECT InPlaceReadFileObject;		// File object of the host device. NULL if in-place reads are disabled.
	uint64 InPlaceReadDataOffset;			// Offset of the data area on the host device
	ULONG InPlaceReadSectorSize;
	volatile LONGLONG InPlaceReadNextOffset;	// End of the last read. Used to detect sequential reads.
	volatile LONG InPlaceReadWasIdle;		// No other read was pending when the last read was dispatched
	LIST_ENTRY InPlaceReadQueue;			// Reads whose host IO has completed
	KSPIN_LOCK InPlaceReadQueueLock;
	EX_RUNDOWN_REF InPlaceReadKeyRundown;	// Held while an in-place read is decrypted

	// Requests that have been dispatched and not yet completed
	LIST_ENTRY PendingWriteList;			// Queued writes
	KSPIN_LOCK PendingWriteLock;			// Protects the lists and counts below and the read-ahead range
	volatile LONG PendingWriteCount;
	volatile LONG PendingReadCount;			// Reads, queued or performed in place

	// Direct writes of a device-hosted volume
	BOOL DirectWritesAllowed;				// Set when the volume is mounted
	LIST_ENTRY DirectWriteList;				// Writes that the host device has not yet completed
	volatile LONG DirectWriteCount;
	KEVENT DirectWriteCompletedEvent;		// Set whenever a write is removed from DirectWriteList
	LIST_ENTRY PendingQueuedReadList;		// Queued reads
	volatile LONG PendingQueuedReadCount;
	volatile LONG PendingFlushCount;		// Queued flushes

	// Filter device
	BOOL IsFilterDevice;
	PDEVICE_OBJECT LowerDeviceObject;
	int64 EncryptedAreaStart;
	volatile int64 EncryptedAreaEnd;
	volatile BOOL EncryptedAreaEndUpdatePending;
	BOOL RemapEncryptedArea;
	int64 RemappedAreaOffset;
	int64 RemappedAreaDataUnitOffset;
	IO_REMOVE_LOCK RemoveLock;

	// Main tread
	PKTHREAD MainThread;
	LIST_ENTRY MainThreadQueue;
	KSPIN_LOCK MainThreadQueueLock;
	KEVENT MainThreadQueueNotEmptyEvent;

	// IO thread
	PKTHREAD IoThread;
	LIST_ENTRY IoThreadQueue;
	KSPIN_LOCK IoThreadQueueLock;
	KEVENT IoThreadQueueNotEmptyEvent;

	// Completion thread
	PKTHREAD CompletionThread;
	LIST_ENTRY CompletionThreadQueue;
	KSPIN_LOCK CompletionThreadQueueLock;
	KEVENT CompletionThreadQueueNotEmptyEvent;

	// Fragment buffers
	uint8 *FragmentBufferA;
	uint8 *FragmentBufferB;
	KEVENT FragmentBufferAFreeEvent;
	KEVENT FragmentBufferBFreeEvent;

	// Read-ahead buffer
	BOOL ReadAheadBufferValid;
	LARGE_INTEGER LastReadOffset;
	ULONG LastReadLength;
	LARGE_INTEGER ReadAheadOffset;
	ULONG ReadAheadLength;
	uint8 *ReadAheadBuffer;
	LARGE_INTEGER MaxReadAheadOffset;

	volatile LONG OutstandingIoCount;
	KEVENT NoOutstandingIoEvent;
	volatile LONG IoThreadPendingRequestCount;

	KEVENT PoolBufferFreeEvent;

	__int64 TotalBytesRead;
	__int64 TotalBytesWritten;

	volatile BOOL StartPending;
	volatile BOOL ThreadExitRequested;

	volatile BOOL Suspended;
	volatile BOOL SuspendPending;
	volatile BOOL StopPending;

	KEVENT QueueResumedEvent;

#ifdef TC_TRACE_IO_QUEUE
	LARGE_INTEGER LastPerformanceCounter;
#endif

 	uint8*  SecRegionData;
 	SIZE_T SecRegionSize;

	volatile BOOL ThreadBlockReadWrite;

	int FragmentSize;

	// Pre-allocated work items
	PCOMPLETE_IRP_WORK_ITEM WorkItemPool;
	ULONG MaxWorkItems;
	LIST_ENTRY FreeWorkItemsList;
	KSEMAPHORE WorkItemSemaphore;
	KSPIN_LOCK WorkItemLock;

	volatile LONG ActiveWorkItems;
	KEVENT NoActiveWorkItemsEvent;
}  EncryptedIoQueue;


typedef struct
{
	EncryptedIoQueue *Queue;
	PIRP OriginalIrp;
	BOOL Write;
	BOOL Flush;
	ULONG OriginalLength;
	LARGE_INTEGER OriginalOffset;
	NTSTATUS Status;
	PMDL TempUserMdl; // NULL if none. Used in MapIrpDataBuffer logic

#ifdef TC_TRACE_IO_QUEUE
	LARGE_INTEGER OriginalIrpOffset;
#endif

} EncryptedIoQueueItem;


typedef struct
{
	EncryptedIoQueueItem *Item;

	BOOL CompleteOriginalIrp;
	LARGE_INTEGER Offset;
	ULONG Length;
	int64 EncryptedOffset;
	ULONG EncryptedLength;
	uint8 *Data;
	uint8 *OrigDataBufferFragment;

	LIST_ENTRY ListEntry;
	LIST_ENTRY CompletionListEntry;
} EncryptedIoRequest;


NTSTATUS EncryptedIoQueueAddIrp (EncryptedIoQueue *queue, PIRP irp);
BOOL EncryptedIoQueueTryInPlaceRead (EncryptedIoQueue *queue, PIRP irp);
BOOL EncryptedIoQueueTryDirectWrite (EncryptedIoQueue *queue, PIRP irp);
void EncryptedIoQueueBlockInPlaceReads (EncryptedIoQueue *queue);
BOOL EncryptedIoQueueIsRunning (EncryptedIoQueue *queue);
BOOL EncryptedIoQueueIsSuspended (EncryptedIoQueue *queue);
NTSTATUS EncryptedIoQueueResumeFromHold (EncryptedIoQueue *queue);
NTSTATUS EncryptedIoQueueStart (EncryptedIoQueue *queue);
NTSTATUS EncryptedIoQueueStop (EncryptedIoQueue *queue);
NTSTATUS EncryptedIoQueueHoldWhenIdle (EncryptedIoQueue *queue, int64 timeout);


#endif // TC_HEADER_DRIVER_ENCRYPTED_IO_QUEUE
