// Built by test_windows_inplace_read.py

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef TEST_TIMEOUT
#define TEST_TIMEOUT 300
#endif

#define CHECK(condition) do { if (!(condition)) { fprintf (stderr, "%s:%d: %s\n", __func__, __LINE__, #condition); _exit (1); } } while (0)

// Kernel types and primitives

typedef int BOOL;
typedef int32_t NTSTATUS, LONG, HRESULT;
typedef uint32_t ULONG, uint32;
typedef int64_t LONGLONG, LONG64, int64;
typedef uint64_t ULONGLONG, uint64;
typedef uint8_t uint8, UCHAR;
typedef signed char CCHAR;
typedef size_t SIZE_T, ULONG_PTR;
typedef void *PVOID, *HANDLE, *PIO_WORKITEM, *PKTHREAD, *PFILE_OBJECT;
typedef int KMUTEX, SECURITY_CLIENT_CONTEXT, KIRQL;
typedef struct { uint64 Value; } UINT64_STRUCT;
typedef struct { int Unused; } CRYPTO_INFO;
typedef union { struct { ULONG LowPart; LONG HighPart; }; LONGLONG QuadPart; } LARGE_INTEGER;
typedef struct { NTSTATUS Status; ULONG_PTR Information; } IO_STATUS_BLOCK;
typedef struct LIST_ENTRY { struct LIST_ENTRY *Flink, *Blink; } LIST_ENTRY, *PLIST_ENTRY;
typedef pthread_mutex_t KSPIN_LOCK;
typedef struct { pthread_mutex_t Lock; pthread_cond_t Changed; LONG Count; } KEVENT, KSEMAPHORE;	// An event is a semaphore with a limit of 1
typedef struct { _Atomic int Count; } IO_REMOVE_LOCK;
typedef struct { pthread_mutex_t Lock; pthread_cond_t Changed; int Count; BOOL RunDown; } EX_RUNDOWN_REF;
typedef struct { CCHAR StackSize; ULONG AlignmentRequirement; ULONG Flags; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct { PDEVICE_OBJECT DeviceToVerify; } ETHREAD, *PETHREAD;
typedef struct MDL { struct MDL *Next; void *StartVa; ULONG ByteCount; BOOL Mapped; BOOL Allocated; BOOL ReadOnly; } MDL, *PMDL;

struct IRP;
typedef NTSTATUS (*PIO_COMPLETION_ROUTINE) (PDEVICE_OBJECT deviceObject, struct IRP *irp, PVOID context);
typedef void (*PIO_WORKITEM_ROUTINE) (PDEVICE_OBJECT deviceObject, PVOID context);

typedef struct
{
	UCHAR MajorFunction;
	UCHAR MinorFunction;
	UCHAR Flags;
	PFILE_OBJECT FileObject;
	union { struct { ULONG Length; ULONG Key; LARGE_INTEGER ByteOffset; } Read, Write; } Parameters;
	PIO_COMPLETION_ROUTINE CompletionRoutine;
	PVOID Context;
	BOOL PendingReturned;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

#define IRP_STACK_LOCATIONS 6

typedef struct IRP
{
	PMDL MdlAddress;
	ULONG Flags;
	IO_STATUS_BLOCK IoStatus;
	CCHAR CurrentLocation;
	CCHAR RequestorMode;
	BOOL Allocated;					// Allocated by the driver for a direct write
	struct { struct { PVOID DriverContext[4]; PETHREAD Thread; LIST_ENTRY ListEntry; } Overlay; } Tail;
	IO_STACK_LOCATION Stack[IRP_STACK_LOCATIONS];
} IRP, *PIRP;

#define VOID void
#define TRUE 1
#define FALSE 0
#define __int64 long long
#define volatile _Atomic
#define S_OK 0
#define STATUS_SUCCESS 0
#define STATUS_PENDING 0x103
#define STATUS_MORE_PROCESSING_REQUIRED ((NTSTATUS) 0xc0000016)
#define STATUS_UNSUCCESSFUL ((NTSTATUS) 0xc0000001)
#define STATUS_END_OF_FILE ((NTSTATUS) 0xc0000011)
#define STATUS_DEVICE_BUSY ((NTSTATUS) 0x80000011)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS) 0xc000009a)
#define STATUS_DEVICE_NOT_READY ((NTSTATUS) 0xc00000a3)
#define STATUS_IO_TIMEOUT ((NTSTATUS) 0xc00000b5)
#define IoIsErrorUserInduced(status) ((status) == STATUS_DEVICE_NOT_READY || (status) == STATUS_IO_TIMEOUT)
#define STATUS_DELETE_PENDING ((NTSTATUS) 0xc0000056)
#define NT_SUCCESS(status) ((NTSTATUS) (status) >= 0)
#define ENCRYPTION_DATA_UNIT_SIZE 512
#define IRP_MJ_READ 3
#define IRP_MJ_WRITE 4
#define IRP_MJ_FLUSH_BUFFERS 9
#define IRP_PAGING_IO 2
#define IRP_NOCACHE 1
#define SL_WRITE_THROUGH 4
#define PAGE_SIZE 4096
#define max(a, b) ((a) > (b) ? (a) : (b))
#define FIELD_OFFSET(type, field) offsetof (type, field)
#define IRP_MN_NORMAL 0
#define IRP_MN_MDL 2
#define InterlockedExchange64(target, value) atomic_exchange (target, value)
#define InterlockedExchange(target, value) atomic_exchange (target, value)
#define APC_LEVEL 1
#define DISPATCH_LEVEL 2
#define HighPagePriority 32
#define MdlMappingNoExecute 0x40000000
#define MdlMappingNoWrite 0x80000000
#define IO_DISK_INCREMENT 0
#define Executive 0
#define KernelMode 0
#define DelayedWorkQueue 0
#define CONTAINING_RECORD(address, type, field) ((type *) ((char *) (address) - offsetof (type, field)))
#define UNREFERENCED_PARAMETER(parameter) ((void) (parameter))
#define C_ASSERT(condition) _Static_assert (condition, #condition)
#define Dump(...) ((void) 0)
#define KeAcquireSpinLock(lock, irql) ((void) (irql), pthread_mutex_lock (lock), HeldSpinLock = (lock))
#define KeReleaseSpinLock(lock, irql) ((void) (irql), HeldSpinLock = NULL, pthread_mutex_unlock (lock))
#define DO_DIRECT_IO 0x10
#define InterlockedIncrement(value) (atomic_fetch_add (value, 1) + 1)
#define InterlockedDecrement(value) (atomic_fetch_sub (value, 1) - 1)
#define InterlockedExchangeAdd64(value, addend) __atomic_fetch_add (value, addend, __ATOMIC_SEQ_CST)
#define MmGetMdlByteCount(mdl) ((mdl)->ByteCount)
#define MmGetMdlVirtualAddress(mdl) ((mdl)->StartVa)
#define MmUnlockPages(mdl) CHECK (!"temporary MDL")

static _Thread_local KIRQL CurrentIrql;
static _Thread_local BOOL IsWorkItemThread;
static _Thread_local BOOL InHostCompletion;		// The thread is in the completion routine of an in-place read
static _Thread_local KSPIN_LOCK *HeldSpinLock;
static ULONG_PTR RemainingStackSize;
static _Atomic BOOL FailMapping, FailRemoveLock, FailCompletionRoutine, FailWorkItemWait;
static _Atomic BOOL FailAllocation, MisalignAllocation, FailMdl, FailIrp;
static _Atomic BOOL *SetDuringMapping;				// Set when the buffer of the caller is mapped
static _Atomic int Allocations, AllocatedMdls, AllocatedIrps;
static _Atomic int RemoveLockLimit = INT_MAX;		// The remove lock cannot be acquired more often than this

#define KeGetCurrentIrql() CurrentIrql
#define IoGetRemainingStackSize() RemainingStackSize
#define TCalloc(size) TestAlloc (size)
#define TCfree(memory) TestFree (memory)

// A buffer of at least a page begins at a page boundary, as in the nonpaged pool
static void *TestAlloc (size_t size)
{
	uint8 *memory;

	CHECK (CurrentIrql <= DISPATCH_LEVEL && size >= PAGE_SIZE);
	if (FailAllocation)
		return NULL;

	CHECK (posix_memalign ((void **) &memory, PAGE_SIZE, size + PAGE_SIZE) == 0);
	++Allocations;
	return memory + (MisalignAllocation ? ENCRYPTION_DATA_UNIT_SIZE : 0);
}

static void TestFree (void *memory)
{
	CHECK (memory != NULL && CurrentIrql <= DISPATCH_LEVEL);
	free ((void *) ((uintptr_t) memory & ~(uintptr_t) (PAGE_SIZE - 1)));
	--Allocations;
}

static PMDL IoAllocateMdl (void *address, ULONG length, BOOL secondary, BOOL chargeQuota, struct IRP *irp)
{
	PMDL mdl;

	CHECK (!secondary && !chargeQuota && !irp && CurrentIrql <= DISPATCH_LEVEL);
	if (FailMdl)
		return NULL;

	CHECK ((mdl = calloc (1, sizeof (*mdl))) != NULL);
	mdl->StartVa = address;
	mdl->ByteCount = length;
	mdl->Allocated = TRUE;
	++AllocatedMdls;
	return mdl;
}

static void MmBuildMdlForNonPagedPool (PMDL mdl)
{
	CHECK (mdl->Allocated);
	mdl->Mapped = TRUE;
}

// The queue has no temporary MDL in this harness
static void IoFreeMdl (PMDL mdl)
{
	CHECK (mdl && mdl->Allocated && CurrentIrql <= DISPATCH_LEVEL);
	free (mdl);
	--AllocatedMdls;
}

static HRESULT ULongLongAdd (ULONGLONG a, ULONGLONG b, ULONGLONG *result)
{
	return __builtin_add_overflow (a, b, result) ? -1 : S_OK;
}

static void InitializeListHead (PLIST_ENTRY head) { head->Flink = head->Blink = head; }
static void RemoveEntryList (PLIST_ENTRY entry) { entry->Blink->Flink = entry->Flink; entry->Flink->Blink = entry->Blink; }

static void InsertTailList (PLIST_ENTRY head, PLIST_ENTRY entry)
{
	entry->Flink = head;
	entry->Blink = head->Blink;
	head->Blink->Flink = entry;
	head->Blink = entry;
}

static PLIST_ENTRY RemoveHeadList (PLIST_ENTRY head)
{
	PLIST_ENTRY entry = head->Flink;
	CHECK (entry != head);
	RemoveEntryList (entry);
	return entry;
}

static void ExInterlockedInsertTailList (PLIST_ENTRY head, PLIST_ENTRY entry, KSPIN_LOCK *lock)
{
	pthread_mutex_lock (lock);
	InsertTailList (head, entry);
	pthread_mutex_unlock (lock);
}

static PLIST_ENTRY ExInterlockedRemoveHeadList (PLIST_ENTRY head, KSPIN_LOCK *lock)
{
	PLIST_ENTRY entry = NULL;
	pthread_mutex_lock (lock);
	if (head->Flink != head)
		entry = RemoveHeadList (head);
	pthread_mutex_unlock (lock);
	return entry;
}

static void InitEvent (KEVENT *event, LONG count)
{
	pthread_mutex_init (&event->Lock, NULL);
	pthread_cond_init (&event->Changed, NULL);
	event->Count = count;
}

static void KeReleaseSemaphore (KSEMAPHORE *semaphore, int increment, LONG adjustment, BOOL wait)
{
	(void) increment; (void) wait;
	pthread_mutex_lock (&semaphore->Lock);
	semaphore->Count += adjustment;
	pthread_cond_broadcast (&semaphore->Changed);
	pthread_mutex_unlock (&semaphore->Lock);
}

static void KeSetEvent (KEVENT *event, int increment, BOOL wait)
{
	(void) increment; (void) wait;

	// The completion routine of an in-place read must not access the queue once the completion thread can remove
	// the IRP from the list: the volume may be dismounted by then
	CHECK (!InHostCompletion || HeldSpinLock != NULL);

	pthread_mutex_lock (&event->Lock);
	event->Count = 1;
	pthread_cond_broadcast (&event->Changed);
	pthread_mutex_unlock (&event->Lock);
}

static void KeResetEvent (KEVENT *event)
{
	pthread_mutex_lock (&event->Lock);
	event->Count = 0;
	pthread_mutex_unlock (&event->Lock);
}

static KSEMAPHORE *FailingWait;

static NTSTATUS KeWaitForSingleObject (KEVENT *object, int reason, int mode, BOOL alertable, void *timeout)
{
	(void) reason; (void) mode; (void) alertable; (void) timeout;
	CHECK (CurrentIrql < DISPATCH_LEVEL);
	if (FailWorkItemWait && object == FailingWait)
		return STATUS_UNSUCCESSFUL;
	pthread_mutex_lock (&object->Lock);
	while (object->Count == 0)
		pthread_cond_wait (&object->Changed, &object->Lock);
	--object->Count;
	pthread_mutex_unlock (&object->Lock);
	return STATUS_SUCCESS;
}

static void ExInitializeRundownProtection (EX_RUNDOWN_REF *rundown)
{
	pthread_mutex_init (&rundown->Lock, NULL);
	pthread_cond_init (&rundown->Changed, NULL);
	rundown->Count = 0;
	rundown->RunDown = FALSE;
}

static BOOL ExAcquireRundownProtection (EX_RUNDOWN_REF *rundown)
{
	BOOL acquired;
	pthread_mutex_lock (&rundown->Lock);
	acquired = !rundown->RunDown;
	if (acquired)
		++rundown->Count;
	pthread_mutex_unlock (&rundown->Lock);
	return acquired;
}

static void ExReleaseRundownProtection (EX_RUNDOWN_REF *rundown)
{
	pthread_mutex_lock (&rundown->Lock);
	CHECK (rundown->Count > 0);
	--rundown->Count;
	pthread_cond_broadcast (&rundown->Changed);
	pthread_mutex_unlock (&rundown->Lock);
}

static void ExWaitForRundownProtectionRelease (EX_RUNDOWN_REF *rundown)
{
	CHECK (CurrentIrql <= APC_LEVEL);
	pthread_mutex_lock (&rundown->Lock);
	rundown->RunDown = TRUE;
	while (rundown->Count > 0)
		pthread_cond_wait (&rundown->Changed, &rundown->Lock);
	pthread_mutex_unlock (&rundown->Lock);
}

static NTSTATUS IoAcquireRemoveLock (IO_REMOVE_LOCK *lock, PVOID tag)
{
	(void) tag;
	if (FailRemoveLock || lock->Count >= RemoveLockLimit)
		return STATUS_DELETE_PENDING;
	++lock->Count;
	return STATUS_SUCCESS;
}

static void IoReleaseRemoveLock (IO_REMOVE_LOCK *lock, PVOID tag)
{
	(void) tag;		// The IRP may have been completed: the tag must not be dereferenced
	CHECK (--lock->Count >= 0);
}

static BOOL IsListEmpty (PLIST_ENTRY head) { return head->Flink == head; }

static void *MmGetSystemAddressForMdlSafe (PMDL mdl, ULONG priority)
{
	// The data of a write is only read
	CHECK (priority == (HighPagePriority | MdlMappingNoExecute | (mdl->ReadOnly ? MdlMappingNoWrite : 0)));
	if (SetDuringMapping)
		*SetDuringMapping = TRUE;
	if (FailMapping)
		return NULL;
	CHECK (CurrentIrql <= APC_LEVEL || mdl->Mapped);
	mdl->Mapped = TRUE;
	return mdl->StartVa;
}

// The stack location of CurrentLocation n is Stack[n - 1]. The location of a lower device has a lower index.
static PIO_STACK_LOCATION IoGetCurrentIrpStackLocation (PIRP irp)
{
	CHECK (irp->CurrentLocation >= 1 && irp->CurrentLocation <= IRP_STACK_LOCATIONS);
	return &irp->Stack[irp->CurrentLocation - 1];
}

static PIO_STACK_LOCATION IoGetNextIrpStackLocation (PIRP irp)
{
	CHECK (irp->CurrentLocation >= 2 && irp->CurrentLocation <= IRP_STACK_LOCATIONS);
	return &irp->Stack[irp->CurrentLocation - 2];
}

static void IoCopyCurrentIrpStackLocationToNext (PIRP irp)
{
	PIO_STACK_LOCATION next = IoGetNextIrpStackLocation (irp);
	*next = *IoGetCurrentIrpStackLocation (irp);
	next->CompletionRoutine = NULL;
	next->Context = NULL;
	next->PendingReturned = FALSE;
}

static DEVICE_OBJECT VolumeDevice;

// Allocates memory, unlike IoSetCompletionRoutine
static NTSTATUS IoSetCompletionRoutineEx (PDEVICE_OBJECT device, PIRP irp, PIO_COMPLETION_ROUTINE routine, PVOID context, BOOL success, BOOL error, BOOL cancel)
{
	PIO_STACK_LOCATION next = IoGetNextIrpStackLocation (irp);
	CHECK (device == &VolumeDevice);
	CHECK (success && error && cancel);

	if (FailCompletionRoutine)
		return STATUS_INSUFFICIENT_RESOURCES;

	next->CompletionRoutine = routine;
	next->Context = context;
	return STATUS_SUCCESS;
}

// The stack locations of an IRP allocated for a device are those below the location of the caller
static PIRP IoAllocateIrp (CCHAR stackSize, BOOL chargeQuota)
{
	PIRP irp;

	CHECK (!chargeQuota && stackSize >= 1 && stackSize < IRP_STACK_LOCATIONS && CurrentIrql <= DISPATCH_LEVEL);
	if (FailIrp)
		return NULL;

	CHECK ((irp = calloc (1, sizeof (*irp))) != NULL);
	irp->CurrentLocation = (CCHAR) (stackSize + 1);
	irp->RequestorMode = 1;		// The driver must set the mode
	irp->Allocated = TRUE;
	++AllocatedIrps;
	return irp;
}

static void IoFreeIrp (PIRP irp)
{
	CHECK (irp && irp->Allocated && CurrentIrql <= DISPATCH_LEVEL);
	free (irp);
	--AllocatedIrps;
}

static void IoSetDeviceToVerify (PETHREAD thread, PDEVICE_OBJECT device)
{
	thread->DeviceToVerify = device;
}

static void IoMarkIrpPending (PIRP irp)
{
	IoGetCurrentIrpStackLocation (irp)->PendingReturned = TRUE;
}

static BOOL RegionsOverlap (unsigned __int64 start1, unsigned __int64 end1, unsigned __int64 start2, unsigned __int64 end2);
static NTSTATUS IoCallDriver (PDEVICE_OBJECT device, PIRP irp);
static NTSTATUS TCCompleteDiskIrp (PIRP irp, NTSTATUS status, ULONG_PTR information);
static PDEVICE_OBJECT IoGetRelatedDeviceObject (PFILE_OBJECT fileObject);
static void IoQueueWorkItem (PIO_WORKITEM workItem, PIO_WORKITEM_ROUTINE routine, int queueType, PVOID context);
static void DecryptDataUnits (uint8 *data, UINT64_STRUCT *unit, uint32 unitCount, CRYPTO_INFO *cryptoInfo);
static void DecryptDataUnitsCurrentThreadEx (uint8 *data, UINT64_STRUCT *unit, uint32 unitCount, CRYPTO_INFO *cryptoInfo);
static void EncryptDataUnitsCurrentThreadEx (uint8 *data, UINT64_STRUCT *unit, uint32 unitCount, CRYPTO_INFO *cryptoInfo);
static void ReleasePoolBuffer (void *queue, void *buffer);

#include "inplace_read_types.inc"
#include "inplace_read_code.inc"

// Volume and host device

#define UNIT ENCRYPTION_DATA_UNIT_SIZE
#define DISK_UNITS 4096
#define DATA_OFFSET (UNIT * 264)			// Offset of the data area on the host device
#define HOST_STACK_SIZE 3
#define WORK_ITEMS 4
#define MAX_UNITS DISK_UNITS
#define RANDOM_DISK_UNITS 64				// Part of the disk and maximum length of a request used by the random test
#define RANDOM_MAX_UNITS 8

static EncryptedIoQueue Queue;
static CRYPTO_INFO CryptoInfo;
static DEVICE_OBJECT HostDevice;
static int HostFileObject;
static COMPLETE_IRP_WORK_ITEM WorkItems[WORK_ITEMS];

static PDEVICE_OBJECT IoGetRelatedDeviceObject (PFILE_OBJECT fileObject)
{
	CHECK (fileObject == (PFILE_OBJECT) &HostFileObject);

	// The host device may be gone unless OutstandingIoCount is held
	CHECK (Queue.OutstandingIoCount > 0 && Queue.RemoveLock.Count > 0);
	return &HostDevice;
}

static uint8 Disk[DISK_UNITS * UNIT];		// Encrypted data area
static pthread_mutex_t DiskLock = PTHREAD_MUTEX_INITIALIZER;

static pthread_mutex_t TestLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t TestChanged = PTHREAD_COND_INITIALIZER;
static BOOL HoldHost, HoldDecryption, HoldEncryption, HoldWorkItems, HoldLegacy;
static int HostPermits;					// Number of requests the host device completes although it is held
static _Atomic BOOL RandomDelays, KeysErased;
static BOOL HostCompletesInCall, HostFails, HostTransfersLess;
static NTSTATUS HostFailure = STATUS_UNSUCCESSFUL;
static ETHREAD CallerThread;
static int HostCalls, HostWrites, HostWaiting, Decrypting, Decryptions, PoolDecryptions, Encrypting, Encryptions, LegacyCompleted, MaxBatch;
static _Atomic int Completed;
static _Atomic BOOL ThreadsExit;

typedef struct TestIrp
{
	IRP Irp;
	MDL Mdl;
	uint8 *Buffer;
	uint8 *Plain;					// Copy of the data of a write
	BOOL Write;
	BOOL Flush;
	PIRP HostIrp;					// IRP that the driver sent to the host device for a direct write
	uint32 Unit, Units;
	uint32 MinVersion[MAX_UNITS];	// Versions the units had when the read was dispatched
	BOOL CheckVersions;
	BOOL InPlace;
	BOOL Done;
	NTSTATUS Status;
	ULONG_PTR Information;
	struct TestIrp *NextHost;
	struct TestIrp *Nested;			// Read that a completion routine of an upper driver issues and waits for
} TestIrp;

static void Delay (void)
{
	if (RandomDelays)
		usleep (arc4random_uniform (40));
}

static void WaitWhile (BOOL *held)
{
	pthread_mutex_lock (&TestLock);
	while (*held)
		pthread_cond_wait (&TestChanged, &TestLock);
	pthread_mutex_unlock (&TestLock);
}

static void SetHeld (BOOL *held, BOOL value)
{
	pthread_mutex_lock (&TestLock);
	*held = value;
	pthread_cond_broadcast (&TestChanged);
	pthread_mutex_unlock (&TestLock);
}

static void WaitFor (int *counter, int value)
{
	pthread_mutex_lock (&TestLock);
	while (*counter < value)
		pthread_cond_wait (&TestChanged, &TestLock);
	pthread_mutex_unlock (&TestLock);
}

static void Count (int *counter, int change)
{
	pthread_mutex_lock (&TestLock);
	*counter += change;
	pthread_cond_broadcast (&TestChanged);
	pthread_mutex_unlock (&TestLock);
}

// Each data unit is encrypted with its own pattern, which differs from that of any other unit at most positions
static void Crypt (uint8 *data, uint64 firstUnit, uint32 unitCount)
{
	for (uint32 i = 0; i < unitCount * UNIT; ++i)
		data[i] ^= (uint8) (((firstUnit + i / UNIT) * 37 + 1) * (i % UNIT + 3));
}

static void DecryptDataUnits (uint8 *data, UINT64_STRUCT *unit, uint32 unitCount, CRYPTO_INFO *cryptoInfo)
{
	Count (&PoolDecryptions, 1);
	DecryptDataUnitsCurrentThreadEx (data, unit, unitCount, cryptoInfo);
}

static void DecryptDataUnitsCurrentThreadEx (uint8 *data, UINT64_STRUCT *unit, uint32 unitCount, CRYPTO_INFO *cryptoInfo)
{
	CHECK (cryptoInfo == &CryptoInfo);
	CHECK (CurrentIrql <= APC_LEVEL);
	Count (&Decrypting, 1);
	WaitWhile (&HoldDecryption);

	pthread_mutex_lock (&Queue.InPlaceReadKeyRundown.Lock);
	CHECK (Queue.InPlaceReadKeyRundown.Count > 0);
	pthread_mutex_unlock (&Queue.InPlaceReadKeyRundown.Lock);

	Crypt (data, unit->Value, unitCount);
	CHECK (!KeysErased);
	Count (&Decryptions, 1);
}

static void EncryptDataUnitsCurrentThreadEx (uint8 *data, UINT64_STRUCT *unit, uint32 unitCount, CRYPTO_INFO *cryptoInfo)
{
	CHECK (cryptoInfo == &CryptoInfo);
	CHECK (CurrentIrql <= APC_LEVEL);
	Count (&Encrypting, 1);
	WaitWhile (&HoldEncryption);

	pthread_mutex_lock (&Queue.InPlaceReadKeyRundown.Lock);
	CHECK (Queue.InPlaceReadKeyRundown.Count > 0);
	pthread_mutex_unlock (&Queue.InPlaceReadKeyRundown.Lock);

	Crypt (data, unit->Value, unitCount);
	CHECK (!KeysErased);
	Count (&Encryptions, 1);
}

static void ReleasePoolBuffer (void *queue, void *buffer)
{
	CHECK (queue == &Queue);
	free (buffer);
}

static void FillUnit (uint8 *data, uint32 version)
{
	for (uint32 i = 0; i < UNIT / sizeof (version); ++i)
		memcpy (data + i * sizeof (version), &version, sizeof (version));
}

// Copies units between the disk and a buffer one at a time, so that concurrent requests interleave
static void DiskIo (BOOL write, uint8 *buffer, uint32 unit, uint32 units)
{
	CHECK (unit + units <= DISK_UNITS);
	for (uint32 i = 0; i < units; ++i)
	{
		pthread_mutex_lock (&DiskLock);
		if (write)
			memcpy (Disk + (unit + i) * UNIT, buffer + i * UNIT, UNIT);
		else
			memcpy (buffer + i * UNIT, Disk + (unit + i) * UNIT, UNIT);
		pthread_mutex_unlock (&DiskLock);
		Delay ();
	}
}

// Completes an IRP as the IO manager does for the host device
static void CompleteHostRead (TestIrp *test)
{
	PIRP irp = &test->Irp;
	PIO_STACK_LOCATION hostSp = IoGetCurrentIrpStackLocation (irp);
	ULONG length = hostSp->Parameters.Read.Length;
	PIO_COMPLETION_ROUTINE routine = hostSp->CompletionRoutine;
	PVOID context = hostSp->Context;
	KIRQL irql = CurrentIrql;

	if (HostFails)
	{
		irp->IoStatus.Status = HostFailure;
		irp->IoStatus.Information = 0;

		// As the class driver of a disk does
		if (IoIsErrorUserInduced (HostFailure) && irp->Tail.Overlay.Thread)
			irp->Tail.Overlay.Thread->DeviceToVerify = &HostDevice;
	}
	else
	{
		DiskIo (FALSE, test->Buffer, (uint32) ((hostSp->Parameters.Read.ByteOffset.QuadPart - DATA_OFFSET) / UNIT), length / UNIT);
		irp->IoStatus.Status = STATUS_SUCCESS;
		irp->IoStatus.Information = HostTransfersLess ? length - UNIT : length;
	}

	++irp->CurrentLocation;
	CHECK (routine != NULL);

	// A completion routine may be called at DISPATCH_LEVEL in an arbitrary thread
	CurrentIrql = DISPATCH_LEVEL;
	InHostCompletion = TRUE;
	CHECK (routine (NULL, irp, context) == STATUS_MORE_PROCESSING_REQUIRED);
	InHostCompletion = FALSE;
	CurrentIrql = irql;
}

// Completes the IRP of a direct write as the IO manager does for the host device
static void CompleteHostWrite (TestIrp *test)
{
	PIRP hostIrp = test->HostIrp;
	PIO_STACK_LOCATION hostSp = IoGetCurrentIrpStackLocation (hostIrp);
	ULONG length = hostSp->Parameters.Write.Length;
	PIO_COMPLETION_ROUTINE routine = hostSp->CompletionRoutine;
	PVOID context = hostSp->Context;
	KIRQL irql = CurrentIrql;

	if (HostFails)
	{
		hostIrp->IoStatus.Status = HostFailure;
		hostIrp->IoStatus.Information = 0;

		if (IoIsErrorUserInduced (HostFailure) && hostIrp->Tail.Overlay.Thread)
			hostIrp->Tail.Overlay.Thread->DeviceToVerify = &HostDevice;
	}
	else
	{
		DiskIo (TRUE, hostIrp->MdlAddress->StartVa, (uint32) ((hostSp->Parameters.Write.ByteOffset.QuadPart - DATA_OFFSET) / UNIT), length / UNIT);
		hostIrp->IoStatus.Status = STATUS_SUCCESS;
		hostIrp->IoStatus.Information = HostTransfersLess ? length - UNIT : length;
	}

	++hostIrp->CurrentLocation;
	CHECK (routine != NULL);

	// The completion routine frees the IRP
	CurrentIrql = DISPATCH_LEVEL;
	InHostCompletion = TRUE;
	CHECK (routine (NULL, hostIrp, context) == STATUS_MORE_PROCESSING_REQUIRED);
	InHostCompletion = FALSE;
	CurrentIrql = irql;
}

static TestIrp *HostQueue;

static NTSTATUS CallHostWrite (PDEVICE_OBJECT device, PIRP hostIrp)
{
	PIO_STACK_LOCATION hostSp, volumeSp;
	TestIrp *test;

	CHECK (device == &HostDevice);
	CHECK (CurrentIrql <= APC_LEVEL);
	CHECK (Queue.OutstandingIoCount >= 2 && Queue.RemoveLock.Count >= 2);
	CHECK (hostIrp->CurrentLocation == device->StackSize + 1);

	--hostIrp->CurrentLocation;
	hostSp = IoGetCurrentIrpStackLocation (hostIrp);
	CHECK (hostSp->CompletionRoutine != NULL);
	test = CONTAINING_RECORD ((PIRP) hostSp->Context, TestIrp, Irp);
	volumeSp = IoGetCurrentIrpStackLocation (&test->Irp);

	CHECK (test->Write && !test->InPlace && volumeSp->PendingReturned);
	CHECK (hostSp->MajorFunction == IRP_MJ_WRITE);
	CHECK (hostSp->MinorFunction == IRP_MN_NORMAL);
	CHECK (hostSp->Flags == SL_WRITE_THROUGH);
	CHECK (hostSp->FileObject == (PFILE_OBJECT) &HostFileObject);
	CHECK (hostSp->Parameters.Write.Key == 0);
	CHECK (hostSp->Parameters.Write.Length == test->Units * UNIT);
	CHECK (hostSp->Parameters.Write.ByteOffset.QuadPart == (LONGLONG) test->Unit * UNIT + DATA_OFFSET);
	CHECK (hostIrp->Flags == IRP_NOCACHE && hostIrp->RequestorMode == KernelMode);
	CHECK (hostIrp->Tail.Overlay.Thread == NULL);

	// The host device receives a buffer of the driver, never that of the caller
	CHECK (hostIrp->MdlAddress && hostIrp->MdlAddress->Allocated && hostIrp->MdlAddress->Mapped && !hostIrp->MdlAddress->Next);
	CHECK (hostIrp->MdlAddress->ByteCount == test->Units * UNIT);
	CHECK (hostIrp->MdlAddress->StartVa != test->Buffer);
	CHECK (((ULONG_PTR) hostIrp->MdlAddress->StartVa & device->AlignmentRequirement) == 0);
	CHECK (memcmp (test->Buffer, test->Plain, test->Units * UNIT) == 0);

	// The volume must not have changed its own stack location
	CHECK (volumeSp->Parameters.Write.ByteOffset.QuadPart == (LONGLONG) test->Unit * UNIT);
	CHECK (volumeSp->Parameters.Write.Length == test->Units * UNIT);
	CHECK (test->Irp.MdlAddress == &test->Mdl);

	// The write is listed while the host device performs it
	CHECK (Queue.DirectWriteCount >= 1 && Queue.DirectWriteCount <= VC_DIRECT_WRITE_MAX_IN_FLIGHT);

	test->InPlace = TRUE;
	test->HostIrp = hostIrp;
	Count (&HostWrites, 1);

	if (HostCompletesInCall)
	{
		CompleteHostWrite (test);
		return STATUS_SUCCESS;
	}

	pthread_mutex_lock (&TestLock);
	test->NextHost = HostQueue;
	HostQueue = test;
	++HostWaiting;
	pthread_cond_broadcast (&TestChanged);
	pthread_mutex_unlock (&TestLock);
	return STATUS_PENDING;
}

static NTSTATUS IoCallDriver (PDEVICE_OBJECT device, PIRP irp)
{
	TestIrp *test = CONTAINING_RECORD (irp, TestIrp, Irp);
	PIO_STACK_LOCATION volumeSp;
	PIO_STACK_LOCATION hostSp;

	if (irp->Allocated)
		return CallHostWrite (device, irp);

	volumeSp = IoGetCurrentIrpStackLocation (irp);
	CHECK (device == &HostDevice);
	CHECK (CurrentIrql <= APC_LEVEL);
	CHECK (volumeSp->PendingReturned);

	// OutstandingIoCount and the remove lock are held for the IRP and by the dispatch routine, which is still in
	// the host device stack when the IRP is completed
	CHECK (Queue.OutstandingIoCount >= 2 && Queue.RemoveLock.Count >= 2);

	--irp->CurrentLocation;
	CHECK (irp->CurrentLocation >= device->StackSize);
	hostSp = IoGetCurrentIrpStackLocation (irp);

	CHECK (hostSp->MajorFunction == IRP_MJ_READ);
	CHECK (hostSp->Flags == 0);
	CHECK (hostSp->FileObject == (PFILE_OBJECT) &HostFileObject);
	CHECK (hostSp->Parameters.Read.Key == 0);
	CHECK (hostSp->Parameters.Read.Length == test->Units * UNIT);
	CHECK (hostSp->Parameters.Read.ByteOffset.QuadPart == (LONGLONG) test->Unit * UNIT + DATA_OFFSET);
	CHECK (irp->MdlAddress == &test->Mdl && test->Mdl.Mapped);

	// The volume must not have changed its own stack location
	CHECK (volumeSp->Parameters.Read.ByteOffset.QuadPart == (LONGLONG) test->Unit * UNIT);
	CHECK (volumeSp->Parameters.Read.Length == test->Units * UNIT);

	test->InPlace = TRUE;
	Count (&HostCalls, 1);

	if (HostCompletesInCall)
	{
		CompleteHostRead (test);
		return STATUS_SUCCESS;
	}

	pthread_mutex_lock (&TestLock);
	test->NextHost = HostQueue;
	HostQueue = test;
	++HostWaiting;
	pthread_cond_broadcast (&TestChanged);
	pthread_mutex_unlock (&TestLock);
	return STATUS_PENDING;
}

static void *HostThread (void *arg)
{
	(void) arg;
	while (TRUE)
	{
		TestIrp *test;

		pthread_mutex_lock (&TestLock);
		while ((!HostQueue || (HoldHost && HostPermits == 0)) && !ThreadsExit)
			pthread_cond_wait (&TestChanged, &TestLock);
		test = HostQueue;
		if (test)
		{
			HostQueue = test->NextHost;
			--HostWaiting;
			if (HoldHost)
				--HostPermits;
		}
		pthread_mutex_unlock (&TestLock);

		if (!test)
			return NULL;

		Delay ();
		if (test->Write)
			CompleteHostWrite (test);
		else
			CompleteHostRead (test);
	}
}

// Completion

static uint32 Version[DISK_UNITS];			// Version of each unit last queued for writing. Owned by the dispatching thread.
static _Atomic uint32 LastVersion;

static BOOL Dispatch (struct TestIrp *test);
static void WaitDone (struct TestIrp *test);

static NTSTATUS TCCompleteDiskIrp (PIRP irp, NTSTATUS status, ULONG_PTR information)
{
	TestIrp *test = CONTAINING_RECORD (irp, TestIrp, Irp);

	CHECK (!test->Done);
	CHECK (CurrentIrql < DISPATCH_LEVEL);
	CHECK (irp->CurrentLocation == IRP_STACK_LOCATIONS);
	CHECK (irp->Stack[IRP_STACK_LOCATIONS - 1].PendingReturned);

	// A read performed in place, or a direct write, must be completed by a work item unless no work item could be
	// obtained
	CHECK (!test->InPlace || IsWorkItemThread || FailWorkItemWait);

	// The file system of the volume must not find the host device in the thread of its caller
	CHECK (CallerThread.DeviceToVerify == NULL);

	if (!test->Write && NT_SUCCESS (status))
	{
		CHECK (information == test->Units * UNIT);

		for (uint32 i = 0; i < test->Units; ++i)
		{
			uint32 version;
			uint8 expected[UNIT];

			memcpy (&version, test->Buffer + i * UNIT, sizeof (version));
			FillUnit (expected, version);
			CHECK (memcmp (test->Buffer + i * UNIT, expected, UNIT) == 0);
			CHECK (version <= LastVersion);
			CHECK (!test->CheckVersions || version >= test->MinVersion[i]);
		}
	}
	else if (!NT_SUCCESS (status))
		CHECK (information == 0);
	else if (test->Write)
		CHECK (information == test->Units * UNIT);

	// The data of a write belongs to the caller
	if (test->Write)
		CHECK (memcmp (test->Buffer, test->Plain, test->Units * UNIT) == 0);

	test->Status = status;
	test->Information = information;

	// The IRP must not be accessed after its completion
	memset (&irp->IoStatus, 0x5d, sizeof (irp->IoStatus));
	memset (&irp->Tail, 0x5d, sizeof (irp->Tail));
	memset (irp->Stack, 0x5d, sizeof (irp->Stack));
	irp->MdlAddress = NULL;
	irp->CurrentLocation = 0;

	if (test->Nested)
	{
		CHECK (Dispatch (test->Nested));
		WaitDone (test->Nested);
	}

	pthread_mutex_lock (&TestLock);
	test->Done = TRUE;
	pthread_cond_broadcast (&TestChanged);
	pthread_mutex_unlock (&TestLock);
	++Completed;
	return status;
}

// Work items

typedef struct { PIO_WORKITEM_ROUTINE Routine; PVOID Context; } QueuedWorkItem;
static QueuedWorkItem QueuedWorkItems[WORK_ITEMS];
static int QueuedWorkItemCount;

static void IoQueueWorkItem (PIO_WORKITEM workItem, PIO_WORKITEM_ROUTINE routine, int queueType, PVOID context)
{
	(void) queueType;
	CHECK (workItem != NULL);
	pthread_mutex_lock (&TestLock);
	CHECK (QueuedWorkItemCount < WORK_ITEMS);
	QueuedWorkItems[QueuedWorkItemCount].Routine = routine;
	QueuedWorkItems[QueuedWorkItemCount++].Context = context;
	pthread_cond_broadcast (&TestChanged);
	pthread_mutex_unlock (&TestLock);
}

static void *WorkItemThread (void *arg)
{
	(void) arg;
	IsWorkItemThread = TRUE;
	while (TRUE)
	{
		QueuedWorkItem item;

		pthread_mutex_lock (&TestLock);
		while ((QueuedWorkItemCount == 0 || HoldWorkItems) && !ThreadsExit)
			pthread_cond_wait (&TestChanged, &TestLock);
		if (QueuedWorkItemCount == 0)
		{
			pthread_mutex_unlock (&TestLock);
			return NULL;
		}
		item = QueuedWorkItems[--QueuedWorkItemCount];
		pthread_mutex_unlock (&TestLock);

		Delay ();
		item.Routine (NULL, item.Context);
	}
}

static void *CompletionThread (void *arg)
{
	(void) arg;
	while (TRUE)
	{
		int decryptions;

		KeWaitForSingleObject (&Queue.CompletionThreadQueueNotEmptyEvent, Executive, KernelMode, FALSE, NULL);
		if (ThreadsExit)
			return NULL;

		pthread_mutex_lock (&TestLock);
		decryptions = Decryptions;
		pthread_mutex_unlock (&TestLock);

		ProcessCompletedHostRequests (&Queue);

		// The thread must return to the queued requests after a batch of reads and must be woken for the next one
		pthread_mutex_lock (&TestLock);
		decryptions = Decryptions - decryptions;
		if (decryptions > MaxBatch)
			MaxBatch = decryptions;
		pthread_mutex_unlock (&TestLock);

		if (decryptions == VC_INPLACE_READ_MAX_BATCH)
		{
			pthread_mutex_lock (&Queue.CompletionThreadQueueNotEmptyEvent.Lock);
			CHECK (Queue.CompletionThreadQueueNotEmptyEvent.Count == 1);
			pthread_mutex_unlock (&Queue.CompletionThreadQueueNotEmptyEvent.Lock);
		}
	}
}

// Stands for the main thread, the IO thread and the completion thread of the queue. Requests are performed in the
// order in which they were queued.
static void *LegacyThread (void *arg)
{
	(void) arg;
	while (TRUE)
	{
		PLIST_ENTRY entry;

		KeWaitForSingleObject (&Queue.MainThreadQueueNotEmptyEvent, Executive, KernelMode, FALSE, NULL);
		if (ThreadsExit)
			return NULL;

		while (TRUE)
		{
			TestIrp *test;
			EncryptedIoQueueItem *item;

			WaitWhile (&HoldLegacy);
			if (!(entry = ExInterlockedRemoveHeadList (&Queue.MainThreadQueue, &Queue.MainThreadQueueLock)))
				break;

			test = CONTAINING_RECORD (CONTAINING_RECORD (entry, IRP, Tail.Overlay.ListEntry), TestIrp, Irp);
			item = calloc (1, sizeof (*item));
			CHECK (item != NULL);
			item->Queue = &Queue;
			item->OriginalIrp = &test->Irp;
			item->Write = test->Write;
			item->Flush = test->Flush;
			item->OriginalLength = test->Units * UNIT;

			// As MainThreadProc does before it processes a request
			WaitForDirectWrites (&Queue, item->Flush, (uint64) test->Unit * UNIT, item->OriginalLength);

			// The host device has completed every direct write that the request follows, and no such write is
			// sent while the request is queued
			for (int pass = 0; pass < 2; ++pass)
			{
				pthread_mutex_lock (&Queue.PendingWriteLock);
				if (test->Flush)
					CHECK (IsListEmpty (&Queue.DirectWriteList) && Queue.DirectWriteCount == 0);
				else
					CHECK (!IsRequestListed (&Queue.DirectWriteList, (uint64) test->Unit * UNIT, item->OriginalLength));
				pthread_mutex_unlock (&Queue.PendingWriteLock);

				if (pass == 0)
					Delay ();
			}

			if (test->Flush)
			{
				// Counted first: the test may look at the counter as soon as the IRP is completed
				Count (&LegacyCompleted, 1);
				CompleteOriginalIrp (item, STATUS_SUCCESS, 0);
				continue;
			}

			if (test->Write)
			{
				uint8 *data = malloc (test->Units * UNIT);
				CHECK (data != NULL);
				memcpy (data, test->Buffer, test->Units * UNIT);
				Crypt (data, test->Unit + DATA_OFFSET / UNIT, test->Units);
				DiskIo (TRUE, data, test->Unit, test->Units);
				free (data);
			}
			else
			{
				DiskIo (FALSE, test->Buffer, test->Unit, test->Units);
				Crypt (test->Buffer, test->Unit + DATA_OFFSET / UNIT, test->Units);
			}

			pthread_mutex_lock (&Queue.PendingWriteLock);
			CHECK (!IsRequestListed (&Queue.DirectWriteList, (uint64) test->Unit * UNIT, item->OriginalLength));
			pthread_mutex_unlock (&Queue.PendingWriteLock);

			Count (&LegacyCompleted, 1);
			CompleteOriginalIrp (item, STATUS_SUCCESS, test->Units * UNIT);
		}
	}
}

// Requests

static TestIrp *NewIrp (BOOL write, uint32 unit, uint32 units)
{
	TestIrp *test = calloc (1, sizeof (*test));
	PIO_STACK_LOCATION irpSp;

	CHECK (test != NULL && units <= MAX_UNITS);
	CHECK (posix_memalign ((void **) &test->Buffer, 4096, (units + 1) * UNIT) == 0);
	memset (test->Buffer, 0xee, (units + 1) * UNIT);

	test->Write = write;
	test->Unit = unit;
	test->Units = units;
	test->Mdl.StartVa = test->Buffer;
	test->Mdl.ByteCount = units * UNIT;
	test->Mdl.ReadOnly = write;
	test->Irp.MdlAddress = &test->Mdl;
	test->Irp.CurrentLocation = IRP_STACK_LOCATIONS;
	test->Irp.Tail.Overlay.Thread = &CallerThread;

	irpSp = IoGetCurrentIrpStackLocation (&test->Irp);
	irpSp->MajorFunction = write ? IRP_MJ_WRITE : IRP_MJ_READ;
	irpSp->Flags = 0x55;
	irpSp->FileObject = (PFILE_OBJECT) &test->Irp;
	irpSp->Parameters.Read.Key = 0x1234;
	irpSp->Parameters.Read.Length = units * UNIT;
	irpSp->Parameters.Read.ByteOffset.QuadPart = (LONGLONG) unit * UNIT;
	return test;
}

static void FreeIrp (TestIrp *test)
{
	free (test->Buffer);
	free (test->Plain);
	free (test);
}

// Dispatches a request as TCDispatchQueueIRP does. Returns TRUE if a read is performed in place or a write is sent
// to the host device.
static BOOL Dispatch (TestIrp *test)
{
	if (test->Flush ? FALSE : test->Write ? EncryptedIoQueueTryDirectWrite (&Queue, &test->Irp) : EncryptedIoQueueTryInPlaceRead (&Queue, &test->Irp))
	{
		CHECK (test->InPlace);
		return TRUE;
	}

	CHECK (!test->InPlace);
	CHECK (EncryptedIoQueueAddIrp (&Queue, &test->Irp) == STATUS_PENDING);
	return FALSE;
}

static void WaitDone (TestIrp *test)
{
	pthread_mutex_lock (&TestLock);
	while (!test->Done)
		pthread_cond_wait (&TestChanged, &TestLock);
	pthread_mutex_unlock (&TestLock);
}

// Returns a write of a new version of the units. It must be dispatched before any other request to these units.
static TestIrp *NewWrite (uint32 unit, uint32 units)
{
	TestIrp *test = NewIrp (TRUE, unit, units);

	for (uint32 i = 0; i < units; ++i)
	{
		Version[unit + i] = ++LastVersion;
		FillUnit (test->Buffer + i * UNIT, Version[unit + i]);
	}

	CHECK ((test->Plain = malloc (units * UNIT)) != NULL);
	memcpy (test->Plain, test->Buffer, units * UNIT);
	return test;
}

static TestIrp *WriteExpect (uint32 unit, uint32 units, BOOL expectDirect)
{
	TestIrp *test = NewWrite (unit, units);

	CHECK (Dispatch (test) == expectDirect);
	return test;
}

// Writes a new version of the units through the queue
static TestIrp *Write (uint32 unit, uint32 units)
{
	return WriteExpect (unit, units, FALSE);
}

static TestIrp *Flush (void)
{
	TestIrp *test = NewIrp (FALSE, 0, 0);

	test->Flush = TRUE;
	IoGetCurrentIrpStackLocation (&test->Irp)->MajorFunction = IRP_MJ_FLUSH_BUFFERS;
	CHECK (!Dispatch (test));
	return test;
}

static TestIrp *Read (uint32 unit, uint32 units, BOOL expectInPlace)
{
	TestIrp *test = NewIrp (FALSE, unit, units);

	test->CheckVersions = TRUE;
	for (uint32 i = 0; i < units; ++i)
		test->MinVersion[i] = Version[unit + i];

	CHECK (Dispatch (test) == expectInPlace);
	return test;
}

// Queues a read that could be performed in place
static TestIrp *QueuedRead (uint32 unit, uint32 units)
{
	TestIrp *test = NewIrp (FALSE, unit, units);

	CHECK (EncryptedIoQueueAddIrp (&Queue, &test->Irp) == STATUS_PENDING);
	return test;
}

static void Finish (TestIrp *test, NTSTATUS expectedStatus)
{
	WaitDone (test);
	CHECK (test->Status == expectedStatus);
	FreeIrp (test);
}

static pthread_t Threads[6];

static void StartQueue (void)
{
	memset (&Queue, 0, sizeof (Queue));
	memset (Version, 0, sizeof (Version));
	ThreadsExit = FALSE;

	HostDevice.StackSize = HOST_STACK_SIZE;
	HostDevice.AlignmentRequirement = 1;
	HostDevice.Flags = DO_DIRECT_IO;
	RemainingStackSize = 16 * 1024;

	Queue.CryptoInfo = &CryptoInfo;
	Queue.DeviceObject = &VolumeDevice;
	Queue.VirtualDeviceLength = DISK_UNITS * UNIT;
	Queue.InPlaceReadFileObject = (PFILE_OBJECT) &HostFileObject;
	Queue.InPlaceReadDataOffset = DATA_OFFSET;
	Queue.InPlaceReadSectorSize = UNIT;
	Queue.InPlaceReadNextOffset = -1;
	Queue.InPlaceReadWasIdle = FALSE;

	// As in EncryptedIoQueueStart
	InitializeListHead (&Queue.InPlaceReadQueue);
	pthread_mutex_init (&Queue.InPlaceReadQueueLock, NULL);
	ExInitializeRundownProtection (&Queue.InPlaceReadKeyRundown);
	InitializeListHead (&Queue.PendingWriteList);
	pthread_mutex_init (&Queue.PendingWriteLock, NULL);
	InitializeListHead (&Queue.DirectWriteList);
	InitEvent (&Queue.DirectWriteCompletedEvent, 0);
	InitializeListHead (&Queue.PendingQueuedReadList);

	InitializeListHead (&Queue.MainThreadQueue);
	pthread_mutex_init (&Queue.MainThreadQueueLock, NULL);
	InitEvent (&Queue.MainThreadQueueNotEmptyEvent, 0);
	InitEvent (&Queue.CompletionThreadQueueNotEmptyEvent, 0);
	InitEvent (&Queue.NoOutstandingIoEvent, 0);
	InitEvent (&Queue.NoActiveWorkItemsEvent, 0);
	InitEvent (&Queue.WorkItemSemaphore, WORK_ITEMS);
	FailingWait = &Queue.WorkItemSemaphore;
	pthread_mutex_init (&Queue.WorkItemLock, NULL);
	InitializeListHead (&Queue.FreeWorkItemsList);
	Queue.WorkItemPool = WorkItems;
	Queue.MaxWorkItems = WORK_ITEMS;
	for (int i = 0; i < WORK_ITEMS; ++i)
	{
		WorkItems[i].WorkItem = &WorkItems[i];
		InsertTailList (&Queue.FreeWorkItemsList, &WorkItems[i].ListEntry);
	}

	// The disk holds version 0 of each unit
	memset (Disk, 0, sizeof (Disk));
	Crypt (Disk, DATA_OFFSET / UNIT, DISK_UNITS);

	HostPermits = HostCalls = HostWrites = HostWaiting = Decrypting = Decryptions = PoolDecryptions = Encrypting = Encryptions = LegacyCompleted = MaxBatch = 0;
	Completed = 0;
	KeysErased = FALSE;

	CHECK (pthread_create (&Threads[0], NULL, HostThread, NULL) == 0);
	CHECK (pthread_create (&Threads[1], NULL, HostThread, NULL) == 0);
	CHECK (pthread_create (&Threads[2], NULL, WorkItemThread, NULL) == 0);
	CHECK (pthread_create (&Threads[3], NULL, CompletionThread, NULL) == 0);
	CHECK (pthread_create (&Threads[4], NULL, LegacyThread, NULL) == 0);
	CHECK (pthread_create (&Threads[5], NULL, WorkItemThread, NULL) == 0);
}

// Waits until the threads have finished the completed requests
static void WaitIdle (void)
{
	for (int i = 0; i < 20000 && (Queue.OutstandingIoCount != 0 || Queue.RemoveLock.Count != 0 || Queue.ActiveWorkItems != 0); ++i)
		usleep (100);
}

static int64 TotalBytesRead (void)
{
	WaitIdle ();
	return __atomic_load_n (&Queue.TotalBytesRead, __ATOMIC_SEQ_CST);
}

static int64 TotalBytesWritten (void)
{
	WaitIdle ();
	return __atomic_load_n (&Queue.TotalBytesWritten, __ATOMIC_SEQ_CST);
}

// All requests must have been completed
static void StopQueue (void)
{
	int freeWorkItems = 0;

	WaitIdle ();
	CHECK (Queue.OutstandingIoCount == 0);
	CHECK (Queue.RemoveLock.Count == 0);
	CHECK (Queue.ActiveWorkItems == 0);
	CHECK (Queue.PendingWriteCount == 0 && Queue.PendingWriteList.Flink == &Queue.PendingWriteList);
	CHECK (Queue.PendingReadCount == 0);
	CHECK (Queue.PendingQueuedReadCount == 0 && IsListEmpty (&Queue.PendingQueuedReadList));
	CHECK (Queue.DirectWriteCount == 0 && IsListEmpty (&Queue.DirectWriteList));
	CHECK (Queue.PendingFlushCount == 0);
	CHECK (Allocations == 0 && AllocatedMdls == 0 && AllocatedIrps == 0);
	CHECK (Queue.InPlaceReadQueue.Flink == &Queue.InPlaceReadQueue);
	CHECK (Queue.InPlaceReadKeyRundown.Count == 0);
	CHECK (Queue.WorkItemSemaphore.Count == WORK_ITEMS);
	for (PLIST_ENTRY entry = Queue.FreeWorkItemsList.Flink; entry != &Queue.FreeWorkItemsList; entry = entry->Flink)
		++freeWorkItems;
	CHECK (freeWorkItems == WORK_ITEMS);

	pthread_mutex_lock (&TestLock);
	ThreadsExit = TRUE;
	pthread_cond_broadcast (&TestChanged);
	pthread_mutex_unlock (&TestLock);
	KeSetEvent (&Queue.CompletionThreadQueueNotEmptyEvent, 0, FALSE);
	KeSetEvent (&Queue.MainThreadQueueNotEmptyEvent, 0, FALSE);
	for (size_t i = 0; i < sizeof (Threads) / sizeof (Threads[0]); ++i)
		pthread_join (Threads[i], NULL);
}

// Tests

static void TestRead (BOOL hostCompletesInCall)
{
	TestIrp *read;

	StartQueue ();
	HostCompletesInCall = hostCompletesInCall;

	Finish (Write (8, 4), STATUS_SUCCESS);
	read = Read (6, 8, TRUE);
	Finish (read, STATUS_SUCCESS);

	CHECK (HostCalls == 1 && Decryptions == 1);
	CHECK (TotalBytesRead () == 8 * UNIT);

	// Only a read above the limit is decrypted by the encryption thread pool
	Finish (Read (0, VC_INPLACE_READ_MAX_UNSPLIT_LENGTH / UNIT, TRUE), STATUS_SUCCESS);
	CHECK (Decryptions == 2 && PoolDecryptions == 0);
	Finish (Read (0, VC_INPLACE_READ_MAX_UNSPLIT_LENGTH / UNIT + 1, TRUE), STATUS_SUCCESS);
	CHECK (Decryptions == 3 && PoolDecryptions == 1);

	HostCompletesInCall = FALSE;
	StopQueue ();
}

// Reads that the read-ahead of the queue serves sooner are queued
static void TestSequentialReads (void)
{
	const uint32 min = VC_INPLACE_READ_SEQUENTIAL_MIN_LENGTH / UNIT, max = VC_INPLACE_READ_SEQUENTIAL_MAX_LENGTH / UNIT;
	TestIrp *read, *first, *second, *write;

	CHECK (min * 4 + max * 2 + 1 <= DISK_UNITS);
	StartQueue ();

	Finish (Read (0, min, TRUE), STATUS_SUCCESS);			// Not sequential
	Finish (Read (min, min, FALSE), STATUS_SUCCESS);
	Finish (Read (min * 2, min - 1, TRUE), STATUS_SUCCESS);	// Too short
	Finish (Read (min * 3 - 1, min, FALSE), STATUS_SUCCESS);
	Finish (Read (0, min, TRUE), STATUS_SUCCESS);			// Not sequential

	// A queued read is taken into account for the next one
	Finish (Read (min, min, FALSE), STATUS_SUCCESS);
	Finish (Read (min * 2, min, FALSE), STATUS_SUCCESS);

	// Paging read
	read = NewIrp (FALSE, min * 3, min);
	read->Irp.Flags = IRP_PAGING_IO;
	CHECK (Dispatch (read));
	Finish (read, STATUS_SUCCESS);

	Finish (Read (min * 4, max, FALSE), STATUS_SUCCESS);
	Finish (Read (min * 4 + max, max + 1, TRUE), STATUS_SUCCESS);	// Too long

	// The queue does not read ahead while another read is pending, be it performed in place
	SetHeld (&HoldHost, TRUE);
	first = Read (0, min, TRUE);
	second = Read (min, min, TRUE);
	SetHeld (&HoldHost, FALSE);
	Finish (first, STATUS_SUCCESS);
	Finish (second, STATUS_SUCCESS);

	// or queued
	SetHeld (&HoldLegacy, TRUE);
	write = Write (DISK_UNITS - 8, 1);
	read = Read (DISK_UNITS - 8, 1, FALSE);
	Finish (Read (0, min, TRUE), STATUS_SUCCESS);
	Finish (Read (min, min, TRUE), STATUS_SUCCESS);
	SetHeld (&HoldLegacy, FALSE);
	Finish (write, STATUS_SUCCESS);
	Finish (read, STATUS_SUCCESS);

	// No read is pending any more, but one was when the last read was dispatched
	Finish (Read (min * 2, min, TRUE), STATUS_SUCCESS);
	Finish (Read (min * 3, min, FALSE), STATUS_SUCCESS);

	StopQueue ();
}

// Each case changes one property of a read that can be performed in place. The read must then be queued and nothing
// may have been changed.
static void TestEligibility (void)
{
	static const char *cases[] = {
		"disabled", "irql", "stack", "minor function", "no mdl", "mdl chain", "short mdl", "empty", "length", "offset", "end", "negative",
		"sector length", "sector offset", "data unit offset", "buffer alignment", "stack locations", "buffered host", "start pending", "stop pending",
		"suspend pending", "suspended", "keys erased", "remove lock", "remove lock of the irp", "mapping", "completion routine", "pending write",
		"pending writes" };
	MDL second = { 0 };

	for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); ++i)
	{
		const char *name = cases[i];
		TestIrp *read, *writes[VC_INPLACE_READ_MAX_PENDING_WRITES + 1] = { 0 };
		PIO_STACK_LOCATION irpSp;
		int writeCount = 0;

		StartQueue ();
		read = NewIrp (FALSE, 8, 8);
		irpSp = IoGetCurrentIrpStackLocation (&read->Irp);
		SetHeld (&HoldLegacy, TRUE);

#define CASE(text) (strcmp (name, text) == 0)
		if CASE ("disabled") Queue.InPlaceReadFileObject = NULL;
		else if CASE ("irql") CurrentIrql = DISPATCH_LEVEL;
		else if CASE ("stack") RemainingStackSize = VC_INPLACE_READ_MIN_STACK_SIZE - 1;
		else if CASE ("minor function") irpSp->MinorFunction = IRP_MN_MDL;
		else if CASE ("no mdl") read->Irp.MdlAddress = NULL;
		else if CASE ("mdl chain") read->Mdl.Next = &second;
		else if CASE ("short mdl") read->Mdl.ByteCount -= 1;
		else if CASE ("empty") irpSp->Parameters.Read.Length = 0;
		else if CASE ("length") irpSp->Parameters.Read.Length -= 1;
		else if CASE ("offset") irpSp->Parameters.Read.ByteOffset.QuadPart += 1;
		else if CASE ("end") irpSp->Parameters.Read.ByteOffset.QuadPart = (DISK_UNITS - 7) * UNIT;
		else if CASE ("negative") irpSp->Parameters.Read.ByteOffset.QuadPart = -8 * UNIT;
		else if CASE ("sector length") { Queue.InPlaceReadSectorSize = 4096; irpSp->Parameters.Read.Length = 4 * UNIT; }
		else if CASE ("sector offset") { Queue.InPlaceReadSectorSize = 4096; irpSp->Parameters.Read.ByteOffset.QuadPart = 12 * UNIT; }
		else if CASE ("data unit offset")
		{
			// The data area of a volume with a malformed header may begin within a data unit
			Queue.InPlaceReadDataOffset = DATA_OFFSET + UNIT / 2;
			irpSp->Parameters.Read.ByteOffset.QuadPart += UNIT / 2;
		}
		else if CASE ("buffer alignment") { HostDevice.AlignmentRequirement = 0xfff; read->Mdl.StartVa = read->Buffer + UNIT; }
		else if CASE ("stack locations") HostDevice.StackSize = IRP_STACK_LOCATIONS;
		else if CASE ("buffered host") HostDevice.Flags = 0;
		else if CASE ("start pending") Queue.StartPending = TRUE;
		else if CASE ("stop pending") Queue.StopPending = TRUE;
		else if CASE ("suspend pending") Queue.SuspendPending = TRUE;
		else if CASE ("suspended") Queue.Suspended = TRUE;
		else if CASE ("keys erased") Queue.ThreadBlockReadWrite = TRUE;
		else if CASE ("remove lock") FailRemoveLock = TRUE;
		else if CASE ("remove lock of the irp") RemoveLockLimit = 1;	// Only the dispatch routine acquires it
		else if CASE ("mapping") FailMapping = TRUE;
		else if CASE ("completion routine") FailCompletionRoutine = TRUE;
		else if CASE ("pending write") writes[writeCount++] = Write (15, 4);
		else if CASE ("pending writes")
		{
			while (writeCount <= VC_INPLACE_READ_MAX_PENDING_WRITES)
				writes[writeCount++] = Write (32, 1);
		}
		else CHECK (!"case");
#undef CASE

		if (EncryptedIoQueueTryInPlaceRead (&Queue, &read->Irp))
		{
			fprintf (stderr, "performed in place: %s\n", name);
			_exit (1);
		}

		CHECK (HostCalls == 0 && !read->InPlace);
		CHECK (Queue.OutstandingIoCount == writeCount && Queue.RemoveLock.Count == writeCount);
		CHECK (Queue.PendingReadCount == 0);
		CHECK (!read->Irp.Stack[IRP_STACK_LOCATIONS - 1].PendingReturned);
		CHECK (read->Irp.Stack[IRP_STACK_LOCATIONS - 2].CompletionRoutine == NULL);
		CHECK (read->Irp.CurrentLocation == IRP_STACK_LOCATIONS);

		CurrentIrql = 0;
		FailRemoveLock = FailMapping = FailCompletionRoutine = FALSE;
		RemoveLockLimit = INT_MAX;
		Queue.StartPending = Queue.StopPending = Queue.SuspendPending = Queue.Suspended = Queue.ThreadBlockReadWrite = FALSE;
		SetHeld (&HoldLegacy, FALSE);
		while (writeCount > 0)
			Finish (writes[--writeCount], STATUS_SUCCESS);
		FreeIrp (read);
		StopQueue ();
	}

	// A read at the limits can be performed in place
	StartQueue ();
	HostDevice.AlignmentRequirement = 0xfff;
	Queue.InPlaceReadSectorSize = 4096;
	HostDevice.StackSize = IRP_STACK_LOCATIONS - 1;
	RemainingStackSize = VC_INPLACE_READ_MIN_STACK_SIZE;
	CurrentIrql = APC_LEVEL;
	Finish (Read (DISK_UNITS - 8, 8, TRUE), STATUS_SUCCESS);
	CurrentIrql = 0;
	StopQueue ();
}

static void TestHostFailure (void)
{
	TestIrp *read;

	StartQueue ();

	HostFails = TRUE;
	Finish (Read (0, 8, TRUE), STATUS_UNSUCCESSFUL);
	HostFails = FALSE;

	HostTransfersLess = TRUE;
	Finish (Read (0, 8, TRUE), STATUS_END_OF_FILE);
	HostTransfersLess = FALSE;

	// The host device records itself in the thread of the IRP, if the IRP has one
	HostFails = TRUE;
	HostFailure = STATUS_IO_TIMEOUT;
	Finish (Read (0, 8, TRUE), STATUS_IO_TIMEOUT);

	read = NewIrp (FALSE, 0, 8);
	read->Irp.Tail.Overlay.Thread = NULL;
	CHECK (Dispatch (read));
	Finish (read, STATUS_IO_TIMEOUT);
	HostFailure = STATUS_UNSUCCESSFUL;
	HostFails = FALSE;

	CHECK (HostCalls == 4 && Decryptions == 0 && TotalBytesRead () == 0);

	// No work item can be obtained
	FailWorkItemWait = TRUE;
	Finish (Read (0, 8, TRUE), STATUS_SUCCESS);
	CHECK (TotalBytesRead () == 8 * UNIT);
	FailWorkItemWait = FALSE;

	StopQueue ();
}

static void *BlockInPlaceReads (void *arg)
{
	(void) arg;
	EncryptedIoQueueBlockInPlaceReads (&Queue);
	KeysErased = TRUE;
	return NULL;
}

static void TestDirectWrite (BOOL hostCompletesInCall)
{
	StartQueue ();
	Queue.DirectWritesAllowed = TRUE;
	HostCompletesInCall = hostCompletesInCall;

	// The write is encrypted by the caller and performed by the host device; a later read returns its data
	Finish (WriteExpect (8, 4, TRUE), STATUS_SUCCESS);
	CHECK (HostWrites == 1 && Encryptions == 1 && LegacyCompleted == 0);
	CHECK (TotalBytesWritten () == 4 * UNIT && TotalBytesRead () == 0);
	Finish (Read (6, 8, TRUE), STATUS_SUCCESS);

	// Only a write up to the limit is sent to the host device
	Finish (WriteExpect (0, VC_DIRECT_WRITE_MAX_LENGTH / UNIT, TRUE), STATUS_SUCCESS);
	Finish (WriteExpect (0, VC_DIRECT_WRITE_MAX_LENGTH / UNIT + 1, FALSE), STATUS_SUCCESS);
	CHECK (HostWrites == 2 && LegacyCompleted == 1);
	Finish (Read (0, VC_DIRECT_WRITE_MAX_LENGTH / UNIT + 1, TRUE), STATUS_SUCCESS);

	HostCompletesInCall = FALSE;
	StopQueue ();
}

// Writes that must be queued. Unless the request is invalid, the queue then performs the write.
static void TestDirectWriteEligibility (void)
{
	static const char *cases[] = {
		"disabled", "irql", "stack", "minor function", "no mdl", "mdl chain", "short mdl", "empty", "long",
		"length", "end", "negative", "sector length", "sector offset", "data unit offset", "buffered host", "start pending", "stop pending",
		"suspend pending", "suspended", "keys erased", "keys erased meanwhile", "keys being erased", "remove lock", "remove lock of the irp",
		"mapping", "buffer", "buffer alignment", "mdl", "irp", "completion routine", "queued write", "queued writes", "queued read",
		"queued reads", "queued flush", "direct write", "direct writes", "read-ahead" };
	MDL second = { 0 };

	for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); ++i)
	{
		enum { MAX_OTHERS = 40 };
		const char *name = cases[i];
		TestIrp *write, *others[MAX_OTHERS] = { 0 };
		PIO_STACK_LOCATION irpSp;
		int otherCount = 0, direct = 0;
		BOOL valid = TRUE, keysErased = FALSE;

		StartQueue ();
		Queue.DirectWritesAllowed = TRUE;
		SetHeld (&HoldLegacy, TRUE);
		SetHeld (&HoldHost, TRUE);

#define CASE(text) (strcmp (name, text) == 0)
		// Requests dispatched before the write
		if CASE ("queued write") { Queue.DirectWritesAllowed = FALSE; others[otherCount++] = Write (15, 4); }
		else if CASE ("queued writes")
		{
			Queue.DirectWritesAllowed = FALSE;
			while (otherCount <= VC_DIRECT_WRITE_MAX_QUEUED_REQUESTS)
				others[otherCount++] = Write (32, 1);
		}
		else if CASE ("queued read") others[otherCount++] = QueuedRead (4, 5);
		else if CASE ("queued reads")
		{
			while (otherCount <= VC_DIRECT_WRITE_MAX_QUEUED_REQUESTS)
				others[otherCount++] = QueuedRead (32, 1);
		}
		else if CASE ("queued flush") others[otherCount++] = Flush ();
		else if CASE ("direct write") { others[otherCount++] = WriteExpect (15, 1, TRUE); direct = 1; }
		else if CASE ("direct writes")
		{
			for (; otherCount < VC_DIRECT_WRITE_MAX_IN_FLIGHT; ++otherCount, ++direct)
				others[otherCount] = WriteExpect (32 + (uint32) otherCount, 1, TRUE);
		}
		Queue.DirectWritesAllowed = TRUE;

		write = NewWrite (8, 8);
		irpSp = IoGetCurrentIrpStackLocation (&write->Irp);

		if CASE ("disabled") Queue.DirectWritesAllowed = FALSE;
		else if CASE ("irql") CurrentIrql = DISPATCH_LEVEL;
		else if CASE ("stack") RemainingStackSize = VC_INPLACE_READ_MIN_STACK_SIZE - 1;
		else if CASE ("minor function") { irpSp->MinorFunction = IRP_MN_MDL; valid = FALSE; }
		else if CASE ("no mdl") { write->Irp.MdlAddress = NULL; valid = FALSE; }
		else if CASE ("mdl chain") { write->Mdl.Next = &second; valid = FALSE; }
		else if CASE ("short mdl") { write->Mdl.ByteCount -= 1; valid = FALSE; }
		else if CASE ("empty") { irpSp->Parameters.Write.Length = 0; valid = FALSE; }
		else if CASE ("long")
		{
			FreeIrp (write);
			write = NewWrite (8, VC_DIRECT_WRITE_MAX_LENGTH / UNIT + 1);
		}
		else if CASE ("length") { irpSp->Parameters.Write.Length -= 1; valid = FALSE; }
		else if CASE ("end") { irpSp->Parameters.Write.ByteOffset.QuadPart = (DISK_UNITS - 7) * UNIT; valid = FALSE; }
		else if CASE ("negative") { irpSp->Parameters.Write.ByteOffset.QuadPart = -8 * UNIT; valid = FALSE; }
		else if CASE ("sector length") { Queue.InPlaceReadSectorSize = 4096; irpSp->Parameters.Write.Length = 4 * UNIT; valid = FALSE; }
		else if CASE ("sector offset") { Queue.InPlaceReadSectorSize = 4096; irpSp->Parameters.Write.ByteOffset.QuadPart = 12 * UNIT; valid = FALSE; }
		else if CASE ("data unit offset")
		{
			Queue.InPlaceReadDataOffset = DATA_OFFSET + UNIT / 2;
			irpSp->Parameters.Write.ByteOffset.QuadPart += UNIT / 2;
			valid = FALSE;
		}
		else if CASE ("buffered host") HostDevice.Flags = 0;
		else if CASE ("start pending") Queue.StartPending = TRUE;
		else if CASE ("stop pending") Queue.StopPending = TRUE;
		else if CASE ("suspend pending") Queue.SuspendPending = TRUE;
		else if CASE ("suspended") Queue.Suspended = TRUE;
		else if CASE ("keys erased") Queue.ThreadBlockReadWrite = TRUE;
		else if CASE ("keys erased meanwhile") SetDuringMapping = &Queue.ThreadBlockReadWrite;
		else if CASE ("keys being erased") { EncryptedIoQueueBlockInPlaceReads (&Queue); keysErased = TRUE; }
		else if CASE ("remove lock") FailRemoveLock = TRUE;
		else if CASE ("remove lock of the irp") RemoveLockLimit = 1;	// Only the dispatch routine acquires it
		else if CASE ("mapping") FailMapping = TRUE;
		else if CASE ("buffer") FailAllocation = TRUE;
		else if CASE ("buffer alignment") { HostDevice.AlignmentRequirement = 0xfff; MisalignAllocation = TRUE; }
		else if CASE ("mdl") FailMdl = TRUE;
		else if CASE ("irp") FailIrp = TRUE;
		else if CASE ("completion routine") FailCompletionRoutine = TRUE;
		else if CASE ("read-ahead") CHECK (SetReadAheadRange (&Queue, DATA_OFFSET + 15 * UNIT, 4 * UNIT));
		else CHECK (otherCount > 0);
#undef CASE

		if (EncryptedIoQueueTryDirectWrite (&Queue, &write->Irp))
		{
			fprintf (stderr, "sent to the host device: %s\n", name);
			_exit (1);
		}

		CHECK (HostWrites == direct && !write->InPlace);
		CHECK (Queue.OutstandingIoCount == otherCount && Queue.RemoveLock.Count == otherCount);
		CHECK (Queue.DirectWriteCount == direct);
		CHECK (Allocations == direct && AllocatedMdls == direct && AllocatedIrps == direct);
		CHECK (Queue.InPlaceReadKeyRundown.Count == 0);
		CHECK (!write->Irp.Stack[IRP_STACK_LOCATIONS - 1].PendingReturned);
		CHECK (write->Irp.CurrentLocation == IRP_STACK_LOCATIONS);
		CHECK (memcmp (write->Buffer, write->Plain, write->Units * UNIT) == 0);

		CurrentIrql = 0;
		RemainingStackSize = 16 * 1024;
		SetDuringMapping = NULL;
		FailRemoveLock = FailMapping = FailCompletionRoutine = FailAllocation = MisalignAllocation = FailMdl = FailIrp = FALSE;
		RemoveLockLimit = INT_MAX;
		Queue.StartPending = Queue.StopPending = Queue.SuspendPending = Queue.Suspended = Queue.ThreadBlockReadWrite = FALSE;
		HostDevice.Flags = DO_DIRECT_IO;

		// The queue performs the write that was not sent to the host device
		if (valid)
			CHECK (EncryptedIoQueueAddIrp (&Queue, &write->Irp) == STATUS_PENDING);

		SetHeld (&HoldLegacy, FALSE);
		SetHeld (&HoldHost, FALSE);

		while (otherCount > 0)
			Finish (others[--otherCount], STATUS_SUCCESS);

		if (valid)
		{
			uint32 unit = write->Unit, units = write->Units;

			Finish (write, STATUS_SUCCESS);
			Finish (Read (unit, units, TRUE), keysErased ? STATUS_DEVICE_BUSY : STATUS_SUCCESS);
		}
		else
			FreeIrp (write);

		StopQueue ();
	}

	// A write at the limits is sent to the host device
	StartQueue ();
	Queue.DirectWritesAllowed = TRUE;
	HostDevice.AlignmentRequirement = 0xfff;
	Queue.InPlaceReadSectorSize = 4096;
	RemainingStackSize = VC_INPLACE_READ_MIN_STACK_SIZE;
	CurrentIrql = APC_LEVEL;
	Finish (WriteExpect (DISK_UNITS - 8, 8, TRUE), STATUS_SUCCESS);
	CurrentIrql = 0;
	Finish (WriteExpect (0, 8, TRUE), STATUS_SUCCESS);
	StopQueue ();
}

static void TestDirectWriteOrdering (void)
{
	TestIrp *direct, *read, *write, *other, *otherRead, *flush, *queuedRead, *queuedWrite, *a, *b, *c;
	TestIrp *inFlight[VC_DIRECT_WRITE_MAX_IN_FLIGHT];

	StartQueue ();
	Queue.DirectWritesAllowed = TRUE;

	// Requests that overlap a write being performed by the host device are queued and not processed before the host
	// device has completed that write. Other requests are not held up.
	SetHeld (&HoldHost, TRUE);
	direct = WriteExpect (8, 4, TRUE);
	WaitFor (&HostWaiting, 1);
	CHECK (Queue.DirectWriteCount == 1);

	read = Read (11, 4, FALSE);
	write = WriteExpect (7, 2, FALSE);
	other = WriteExpect (12, 4, FALSE);		// Overlaps the queued read
	otherRead = Read (0, 7, TRUE);
	a = WriteExpect (20, 4, TRUE);			// Ends where the next one starts
	b = WriteExpect (24, 4, TRUE);
	usleep (20000);
	CHECK (LegacyCompleted == 0 && !read->Done && !write->Done && !other->Done);
	CHECK (Queue.DirectWriteCount == 3);

	SetHeld (&HoldHost, FALSE);
	Finish (direct, STATUS_SUCCESS);
	Finish (read, STATUS_SUCCESS);
	Finish (write, STATUS_SUCCESS);
	Finish (other, STATUS_SUCCESS);
	Finish (otherRead, STATUS_SUCCESS);
	Finish (a, STATUS_SUCCESS);
	Finish (b, STATUS_SUCCESS);

	// The data of the queued writes replaced that of the direct write
	Finish (Read (6, 12, TRUE), STATUS_SUCCESS);

	// A flush follows every write dispatched before it, and no write is sent to the host device while it is queued
	SetHeld (&HoldHost, TRUE);
	direct = WriteExpect (30, 2, TRUE);
	WaitFor (&HostWaiting, 1);
	flush = Flush ();
	CHECK (Queue.PendingFlushCount == 1);
	write = WriteExpect (40, 2, FALSE);
	usleep (20000);
	CHECK (!flush->Done && !write->Done);
	SetHeld (&HoldHost, FALSE);
	Finish (direct, STATUS_SUCCESS);
	Finish (flush, STATUS_SUCCESS);
	Finish (write, STATUS_SUCCESS);
	CHECK (Queue.PendingFlushCount == 0);
	Finish (WriteExpect (40, 2, TRUE), STATUS_SUCCESS);

	// A write does not overtake a queued request that it overlaps
	SetHeld (&HoldLegacy, TRUE);
	queuedRead = QueuedRead (0, 8);
	CHECK (Queue.PendingQueuedReadCount == 1);
	Queue.DirectWritesAllowed = FALSE;
	queuedWrite = Write (16, 4);
	Queue.DirectWritesAllowed = TRUE;

	a = WriteExpect (7, 2, FALSE);
	b = WriteExpect (19, 4, FALSE);
	c = WriteExpect (9, 7, TRUE);			// Between the queued read and the queued write
	Finish (c, STATUS_SUCCESS);
	CHECK (!queuedRead->Done && !queuedWrite->Done && !a->Done);

	SetHeld (&HoldLegacy, FALSE);
	Finish (queuedRead, STATUS_SUCCESS);
	Finish (queuedWrite, STATUS_SUCCESS);
	Finish (a, STATUS_SUCCESS);
	Finish (b, STATUS_SUCCESS);
	CHECK (Queue.PendingQueuedReadCount == 0);
	Finish (Read (0, 24, TRUE), STATUS_SUCCESS);

	// The IO thread does not read ahead a range that a direct write is pending on, and no write to the range of the
	// read-ahead buffer is sent to the host device
	SetHeld (&HoldHost, TRUE);
	direct = WriteExpect (50, 4, TRUE);
	WaitFor (&HostWaiting, 1);
	CHECK (!SetReadAheadRange (&Queue, DATA_OFFSET + 53 * UNIT, 4 * UNIT));
	CHECK (!SetReadAheadRange (&Queue, DATA_OFFSET + 47 * UNIT, 4 * UNIT));
	CHECK (SetReadAheadRange (&Queue, DATA_OFFSET + 46 * UNIT, 4 * UNIT));
	CHECK (SetReadAheadRange (&Queue, DATA_OFFSET + 54 * UNIT, 4 * UNIT));
	CHECK (Queue.ReadAheadOffset.QuadPart == DATA_OFFSET + 54 * UNIT && Queue.ReadAheadLength == 4 * UNIT);
	a = WriteExpect (57, 1, FALSE);			// The last unit of the range
	b = WriteExpect (58, 2, TRUE);
	SetHeld (&HoldHost, FALSE);
	Finish (direct, STATUS_SUCCESS);
	Finish (a, STATUS_SUCCESS);
	Finish (b, STATUS_SUCCESS);
	CHECK (SetReadAheadRange (&Queue, 0, 0));
	Finish (WriteExpect (54, 4, TRUE), STATUS_SUCCESS);

	// A queued request waits for every direct write it overlaps
	SetHeld (&HoldHost, TRUE);
	a = WriteExpect (60, 2, TRUE);
	b = WriteExpect (62, 2, TRUE);
	WaitFor (&HostWaiting, 2);
	read = Read (61, 2, FALSE);
	Count (&HostPermits, 1);
	WaitDone (b);
	usleep (20000);
	CHECK (!a->Done && !read->Done);
	SetHeld (&HoldHost, FALSE);
	Finish (a, STATUS_SUCCESS);
	Finish (b, STATUS_SUCCESS);
	Finish (read, STATUS_SUCCESS);

	// The number of writes pending on the host device is bounded
	SetHeld (&HoldHost, TRUE);
	for (uint32 i = 0; i < VC_DIRECT_WRITE_MAX_IN_FLIGHT; ++i)
		inFlight[i] = WriteExpect (100 + i, 1, TRUE);
	write = WriteExpect (200, 1, FALSE);
	SetHeld (&HoldHost, FALSE);
	for (uint32 i = 0; i < VC_DIRECT_WRITE_MAX_IN_FLIGHT; ++i)
		Finish (inFlight[i], STATUS_SUCCESS);
	Finish (write, STATUS_SUCCESS);

	StopQueue ();
}

static void TestDirectWriteFailure (void)
{
	TestIrp *write, *nested;

	StartQueue ();
	Queue.DirectWritesAllowed = TRUE;

	HostFails = TRUE;
	Finish (WriteExpect (0, 8, TRUE), STATUS_UNSUCCESSFUL);
	HostFails = FALSE;

	HostTransfersLess = TRUE;
	Finish (WriteExpect (0, 8, TRUE), STATUS_END_OF_FILE);
	HostTransfersLess = FALSE;

	// The host device records itself in the thread of an IRP. The IRP of a direct write has none.
	HostFails = TRUE;
	HostFailure = STATUS_IO_TIMEOUT;
	Finish (WriteExpect (0, 8, TRUE), STATUS_IO_TIMEOUT);
	HostFailure = STATUS_UNSUCCESSFUL;
	HostFails = FALSE;

	CHECK (HostWrites == 3 && TotalBytesWritten () == 0);

	// No work item can be obtained
	FailWorkItemWait = TRUE;
	Finish (WriteExpect (0, 8, TRUE), STATUS_SUCCESS);
	CHECK (TotalBytesWritten () == 8 * UNIT && TotalBytesRead () == 0);
	FailWorkItemWait = FALSE;

	// A completion routine of an upper driver issues a read of the volume and waits for it
	write = NewWrite (16, 4);
	nested = NewIrp (FALSE, 32, 4);
	write->Nested = nested;
	CHECK (Dispatch (write));
	Finish (write, STATUS_SUCCESS);
	Finish (nested, STATUS_SUCCESS);

	StopQueue ();
}

static void *DispatchWrite (void *arg)
{
	CHECK (Dispatch ((TestIrp *) arg));
	return NULL;
}

static void *DispatchQueuedWrite (void *arg)
{
	CHECK (!Dispatch ((TestIrp *) arg));
	return NULL;
}

// A write is linked to DirectWriteList only when it has been encrypted
static void TestDirectWriteEncryption (void)
{
	TestIrp *encrypting, *queuedRead, *write;
	pthread_t dispatcher;

	StartQueue ();
	Queue.DirectWritesAllowed = TRUE;

	// The main thread does not wait for a write that is being encrypted, whatever the priority of the thread that
	// encrypts it: a flush is not held up
	SetHeld (&HoldEncryption, TRUE);
	encrypting = NewWrite (0, 8);
	CHECK (pthread_create (&dispatcher, NULL, DispatchWrite, encrypting) == 0);
	WaitFor (&Encrypting, 1);
	CHECK (Queue.DirectWriteCount == 0 && IsListEmpty (&Queue.DirectWriteList));
	Finish (Flush (), STATUS_SUCCESS);

	SetHeld (&HoldEncryption, FALSE);
	pthread_join (dispatcher, NULL);
	Finish (encrypting, STATUS_SUCCESS);
	CHECK (Encryptions == 1 && HostWrites == 1);

	// A request that overlaps the write is queued while the write is being encrypted. The write is queued behind it.
	SetHeld (&HoldLegacy, TRUE);
	SetHeld (&HoldEncryption, TRUE);
	encrypting = NewWrite (16, 8);
	CHECK (pthread_create (&dispatcher, NULL, DispatchQueuedWrite, encrypting) == 0);
	WaitFor (&Encrypting, 2);
	queuedRead = QueuedRead (20, 8);

	SetHeld (&HoldEncryption, FALSE);
	pthread_join (dispatcher, NULL);
	CHECK (Encryptions == 2 && HostWrites == 1 && Queue.DirectWriteCount == 0);

	// A write that is queued anyway is not encrypted first
	write = WriteExpect (24, 8, FALSE);
	CHECK (Encryptions == 2);

	SetHeld (&HoldLegacy, FALSE);
	Finish (queuedRead, STATUS_SUCCESS);
	Finish (encrypting, STATUS_SUCCESS);
	Finish (write, STATUS_SUCCESS);
	Finish (Read (16, 16, TRUE), STATUS_SUCCESS);

	StopQueue ();
}

static void TestDirectWriteKeyErasure (void)
{
	TestIrp *encrypting, *later;
	pthread_t dispatcher, eraser;

	StartQueue ();
	Queue.DirectWritesAllowed = TRUE;

	// The keys are erased while a write is being encrypted
	SetHeld (&HoldEncryption, TRUE);
	encrypting = NewWrite (0, 8);
	CHECK (pthread_create (&dispatcher, NULL, DispatchWrite, encrypting) == 0);
	WaitFor (&Encrypting, 1);

	Queue.ThreadBlockReadWrite = TRUE;
	CHECK (pthread_create (&eraser, NULL, BlockInPlaceReads, NULL) == 0);
	usleep (20000);
	CHECK (!KeysErased);

	SetHeld (&HoldEncryption, FALSE);
	pthread_join (dispatcher, NULL);
	pthread_join (eraser, NULL);
	Finish (encrypting, STATUS_SUCCESS);

	// No data is encrypted from now on: the queue, which fails the write, receives it
	later = NewWrite (8, 8);
	CHECK (!EncryptedIoQueueTryDirectWrite (&Queue, &later->Irp));
	Queue.ThreadBlockReadWrite = FALSE;
	CHECK (!EncryptedIoQueueTryDirectWrite (&Queue, &later->Irp));
	CHECK (Encryptions == 1 && HostWrites == 1);
	FreeIrp (later);

	StopQueue ();
}

static void TestPendingWrites (void)
{
	TestIrp *write, *queuedRead, *reads[6];

	StartQueue ();
	SetHeld (&HoldLegacy, TRUE);

	// A queued read does not affect later reads
	queuedRead = NewIrp (FALSE, 0, 8);
	CHECK (EncryptedIoQueueAddIrp (&Queue, &queuedRead->Irp) == STATUS_PENDING);
	CHECK (Queue.PendingWriteCount == 0);

	write = Write (8, 4);
	CHECK (Queue.PendingWriteCount == 1);

	reads[0] = Read (0, 8, TRUE);		// Ends where the write starts
	reads[1] = Read (12, 4, TRUE);		// Starts where the write ends
	reads[2] = Read (7, 2, FALSE);
	reads[3] = Read (11, 2, FALSE);
	reads[4] = Read (9, 1, FALSE);
	reads[5] = Read (4, 8, FALSE);

	Finish (reads[0], STATUS_SUCCESS);
	Finish (reads[1], STATUS_SUCCESS);
	CHECK (!write->Done && !reads[2]->Done);

	SetHeld (&HoldLegacy, FALSE);
	Finish (queuedRead, STATUS_SUCCESS);
	Finish (write, STATUS_SUCCESS);
	for (int i = 2; i < 6; ++i)
		Finish (reads[i], STATUS_SUCCESS);

	// The completed write is not pending anymore
	CHECK (Queue.PendingWriteCount == 0);
	Finish (Read (8, 4, TRUE), STATUS_SUCCESS);

	CHECK (HostCalls == 3);
	StopQueue ();
}

static void TestKeyErasure (void)
{
	TestIrp *decrypting, *atHost;
	pthread_t thread;

	StartQueue ();

	// The keys are erased while a read is being decrypted and another one is being performed by the host device
	SetHeld (&HoldDecryption, TRUE);
	decrypting = Read (0, 8, TRUE);
	WaitFor (&Decrypting, 1);

	SetHeld (&HoldHost, TRUE);
	atHost = Read (8, 8, TRUE);
	WaitFor (&HostWaiting, 1);

	Queue.ThreadBlockReadWrite = TRUE;
	CHECK (pthread_create (&thread, NULL, BlockInPlaceReads, NULL) == 0);
	usleep (20000);
	CHECK (!KeysErased);

	SetHeld (&HoldDecryption, FALSE);
	pthread_join (thread, NULL);
	Finish (decrypting, STATUS_SUCCESS);

	// The data must not be decrypted from now on
	SetHeld (&HoldHost, FALSE);
	Finish (atHost, STATUS_DEVICE_BUSY);
	CHECK (Decryptions == 1);

	// Erasing the keys again must not block
	EncryptedIoQueueBlockInPlaceReads (&Queue);

	Queue.ThreadBlockReadWrite = FALSE;
	StopQueue ();
}

// A completion routine of an upper driver issues another read of the volume and waits for it. The threads that
// perform and decrypt reads must not be the ones that complete them (see the deferred completion of the queue).
static void TestReentrantCompletion (void)
{
	TestIrp *first, *second;

	StartQueue ();

	first = NewIrp (FALSE, 0, 4);
	second = NewIrp (FALSE, 16, 4);
	first->Nested = second;

	CHECK (Dispatch (first));
	Finish (first, STATUS_SUCCESS);
	Finish (second, STATUS_SUCCESS);

	StopQueue ();
}

// More reads are completed by the host device than there are work items
static void TestWorkItems (void)
{
	TestIrp *reads[WORK_ITEMS * 3];

	StartQueue ();
	SetHeld (&HoldWorkItems, TRUE);

	for (int i = 0; i < WORK_ITEMS * 3; ++i)
		reads[i] = Read (i, 1, TRUE);

	// The completion thread waits for a work item after it has decrypted the next read
	WaitFor (&Decryptions, WORK_ITEMS + 1);
	usleep (20000);
	CHECK (Completed == 0 && Queue.ActiveWorkItems == WORK_ITEMS);
	WaitFor (&Decryptions, WORK_ITEMS + 1);
	pthread_mutex_lock (&TestLock);
	CHECK (Decryptions == WORK_ITEMS + 1);
	pthread_mutex_unlock (&TestLock);

	SetHeld (&HoldWorkItems, FALSE);
	for (int i = 0; i < WORK_ITEMS * 3; ++i)
		Finish (reads[i], STATUS_SUCCESS);

	StopQueue ();
}

// The completion thread must not complete more than a batch of reads before it returns to the queued requests
static void TestBatch (void)
{
	TestIrp *reads[VC_INPLACE_READ_MAX_BATCH * 2 + 3];
	int count = (int) (sizeof (reads) / sizeof (reads[0]));

	StartQueue ();

	// The host device completes all reads while the first one is being decrypted
	SetHeld (&HoldDecryption, TRUE);
	for (int i = 0; i < count; ++i)
		reads[i] = Read (i * 2, 1, TRUE);

	WaitFor (&Decrypting, 1);
	for (int waiting = 1; waiting > 0; usleep (1000))
	{
		pthread_mutex_lock (&TestLock);
		waiting = HostWaiting;
		pthread_mutex_unlock (&TestLock);
	}
	usleep (20000);
	SetHeld (&HoldDecryption, FALSE);

	for (int i = 0; i < count; ++i)
		Finish (reads[i], STATUS_SUCCESS);

	pthread_mutex_lock (&TestLock);
	CHECK (MaxBatch == VC_INPLACE_READ_MAX_BATCH);
	pthread_mutex_unlock (&TestLock);

	StopQueue ();
}

// Each read must return the versions that were dispatched for writing before it, or later ones, and the disk must
// hold the versions dispatched last
static void TestRandom (BOOL directWrites)
{
	enum { REQUESTS = 6000, WINDOW = 24 };
	TestIrp *window[WINDOW] = { 0 };
	TestIrp *final;
	int inPlace = 0, queued = 0, direct = 0, queuedWrites = 0;

	StartQueue ();
	Queue.DirectWritesAllowed = directWrites;
	RandomDelays = TRUE;

	for (int i = 0; i < REQUESTS; ++i)
	{
		int slot = i % WINDOW;
		uint32 units = 1 + arc4random_uniform (RANDOM_MAX_UNITS);
		uint32 unit = arc4random_uniform (RANDOM_DISK_UNITS - units + 1);

		if (window[slot])
			Finish (window[slot], STATUS_SUCCESS);

		if (arc4random_uniform (64) == 0)
			window[slot] = Flush ();
		else if (arc4random_uniform (directWrites ? 2 : 4) == 0)
		{
			window[slot] = NewWrite (unit, units);
			if (Dispatch (window[slot]))
				++direct;
			else
				++queuedWrites;
		}
		else
		{
			TestIrp *read = NewIrp (FALSE, unit, units);

			read->CheckVersions = TRUE;
			for (uint32 u = 0; u < units; ++u)
				read->MinVersion[u] = Version[unit + u];

			if (Dispatch (read))
				++inPlace;
			else
				++queued;
			window[slot] = read;
		}

		if (arc4random_uniform (8) == 0)
			usleep (arc4random_uniform (300));
	}

	for (int i = 0; i < WINDOW; ++i)
		Finish (window[i], STATUS_SUCCESS);

	// Overlapping writes reached the disk in the order of their dispatch
	final = NewIrp (FALSE, 0, RANDOM_DISK_UNITS);
	Dispatch (final);
	WaitDone (final);
	CHECK (final->Status == STATUS_SUCCESS);
	for (uint32 u = 0; u < RANDOM_DISK_UNITS; ++u)
	{
		uint32 version;
		memcpy (&version, final->Buffer + u * UNIT, sizeof (version));
		CHECK (version == Version[u]);
	}
	FreeIrp (final);

	RandomDelays = FALSE;
	StopQueue ();

	CHECK (inPlace > REQUESTS / 20 && queued > REQUESTS / 20);
	CHECK (directWrites ? (direct > REQUESTS / 20 && queuedWrites > REQUESTS / 50) : direct == 0);
	printf ("%d in place, %d queued, %d written directly, %d queued for writing, ", inPlace, queued, direct, queuedWrites);
}

int main (void)
{
	alarm (TEST_TIMEOUT);
	TestRead (FALSE);
	TestRead (TRUE);
	TestSequentialReads ();
	TestEligibility ();
	TestHostFailure ();
	TestPendingWrites ();
	TestKeyErasure ();
	TestReentrantCompletion ();
	TestWorkItems ();
	TestBatch ();
	TestDirectWrite (FALSE);
	TestDirectWrite (TRUE);
	TestDirectWriteEligibility ();
	TestDirectWriteOrdering ();
	TestDirectWriteFailure ();
	TestDirectWriteEncryption ();
	TestDirectWriteKeyErasure ();
	TestRandom (FALSE);
	TestRandom (TRUE);
	printf ("ok\n");
	return 0;
}
