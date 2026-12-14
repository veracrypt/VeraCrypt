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

#include "CoreUnix.h"
#include "Common/Tcdefs.h"
#include <errno.h>
#include <iostream>
#include <signal.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#if defined(TC_MACOSX) && defined(VC_MACOSX_FUSET)
#include <fcntl.h>
#include <membership.h>
#include <sys/acl.h>
#include <sys/mount.h>
#endif
#ifdef TC_LINUX
#include <fcntl.h>
#include <sys/file.h>
#include <sys/utsname.h>
#endif
#include <stdio.h>
#include <unistd.h>
#include "Platform/FileStream.h"
#include "Platform/MemoryStream.h"
#include "Platform/SystemLog.h"
#include "Core/Unix/UnixUser.h"
#include "Driver/Fuse/FuseService.h"
#include "Volume/VolumePasswordCache.h"

namespace VeraCrypt
{
	static string ResolveMountPoint (const DirectoryPath &directory)
	{
		string path (directory);
		while (path.size() > 1 && path[path.size() - 1] == '/')
			path.erase (path.size() - 1);

		char *resolved = realpath (path.c_str(), NULL);
		string leaf;
		if (!resolved)
		{
			throw_sys_sub_if (errno != ENOENT, path);
			// mkdir creates only the final component. Do not treat a dangling
			// symlink or an unresolved ancestor as a new directory.
			struct stat info;
			if (lstat (path.c_str(), &info) == 0)
			{
				errno = ENOENT;
				throw SystemException (SRC_POS, path);
			}
			throw_sys_sub_if (errno != ENOENT, path);

			const size_t separator = path.find_last_of ('/');
			leaf = path.substr (separator == string::npos ? 0 : separator + 1);
			if (leaf.empty() || leaf == "." || leaf == "..")
				throw ParameterIncorrect (SRC_POS, wstring (directory));
			const string parent = separator == string::npos ? "." : path.substr (0, separator == 0 ? 1 : separator);
			resolved = realpath (parent.c_str(), NULL);
			throw_sys_sub_if (!resolved, path);
		}
		finally_do_arg (char *, resolved, { free (finally_arg); });

		string result (resolved);
		if (!leaf.empty())
			result += (result == "/" ? "" : "/") + leaf;
		return result;
	}

#if defined(TC_MACOSX) && defined(VC_MACOSX_FUSET)
	static string CreateFuseTAuxiliaryDirectory (const string &tempDirectory, uid_t userId)
	{
		// SMB covers the mountpoint's permissions and does not preserve the
		// requesting local uid. Enforce access on an unmounted parent instead,
		// including when sudo removes TMPDIR or a user selects a shared TMPDIR.
		const bool elevated = geteuid() == 0;
		const bool userAcl = elevated && userId != 0;
		const string directoryTemplate = tempDirectory + (elevated ? "/.veracrypt_aux_root_" : "/.veracrypt_aux_")
			+ StringConverter::ToSingle (static_cast <uint64> (userId)) + "-XXXXXXXXXXXX";
		uuid_t userUuid;
		if (userAcl && mbr_uid_to_uuid (userId, userUuid) != 0)
			throw TemporaryDirectoryFailure (SRC_POS, StringConverter::ToWide (directoryTemplate));
		vector <char> temporary (directoryTemplate.begin(), directoryTemplate.end());
		temporary.push_back ('\0');
		throw_sys_sub_if (mkdtemp (&temporary[0]) == NULL, tempDirectory);
		bool ready = false;
		finally_do_arg2 (const char *, &temporary[0], bool &, ready, { if (!finally_arg2) rmdir (finally_arg); });
		const string directory = &temporary[0];

		const int fd = open (directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		throw_sys_sub_if (fd == -1, directory);
		finally_do_arg (int, fd, { close (finally_arg); });
		struct statfs filesystem;
		throw_sys_sub_if (fstatfs (fd, &filesystem) == -1, directory);
		if (filesystem.f_flags & MNT_IGNORE_OWNERSHIP)
			throw TemporaryDirectoryFailure (SRC_POS, StringConverter::ToWide (directory)
				+ L"\nThe temporary filesystem must enforce ownership.");
		struct stat info;
		throw_sys_sub_if (fstat (fd, &info) == -1, directory);
		if (!S_ISDIR (info.st_mode) || info.st_uid != (elevated ? 0 : userId))
			throw TemporaryDirectoryFailure (SRC_POS, StringConverter::ToWide (directory));
		// Keep elevated parents root-owned so the caller cannot replace paths
		// used by privileged setup. Clear inherited ACLs even without a grant.
		acl_t acl = acl_init (userAcl ? 1 : 0);
		throw_sys_sub_if (acl == NULL, directory);
		finally_do_arg (acl_t *, &acl, { acl_free (*finally_arg); });
		if (userAcl)
		{
			acl_entry_t entry;
			throw_sys_sub_if (acl_create_entry (&acl, &entry) == -1, directory);
			throw_sys_sub_if (acl_set_tag_type (entry, ACL_EXTENDED_ALLOW) == -1, directory);
			throw_sys_sub_if (acl_set_qualifier (entry, userUuid) == -1, directory);
			throw_sys_sub_if (acl_set_permset_mask_np (entry,
				ACL_LIST_DIRECTORY | ACL_SEARCH | ACL_READ_ATTRIBUTES | ACL_READ_SECURITY) == -1, directory);
		}
		throw_sys_sub_if (acl_set_fd_np (fd, acl, ACL_TYPE_EXTENDED) == -1, directory);
		throw_sys_sub_if (fchmod (fd, 0700) == -1, directory);
		throw_sys_sub_if (fstat (fd, &info) == -1, directory);
		if ((info.st_mode & 0777) != 0700)
			throw TemporaryDirectoryFailure (SRC_POS, StringConverter::ToWide (directory));

		ready = true;
		return directory;
	}

	static bool IsOtherUsersFuseTAuxiliaryMount (const MountedFilesystem &mount, uid_t userId, uid_t realUserId)
	{
		// Preserve root's existing discovery scope; only unprivileged callers
		// can be excluded by the private parent.
		if (mount.Type != "smbfs" || mount.Owner != 0 || userId == 0)
			return false;
		const string path = mount.MountPoint;
		const string parent = path.substr (0, path.find_last_of ('/'));
		const string name = parent.substr (parent.find_last_of ('/') + 1);
		const string prefix = ".veracrypt_aux_root_";
		if (name.compare (0, prefix.size(), prefix) == 0)
		{
			const string id = name.substr (prefix.size(), name.find ('-', prefix.size()) - prefix.size());
			if (!id.empty() && id.find_first_not_of ("0123456789") == string::npos)
				return id != StringConverter::ToSingle (static_cast <uint64> (userId))
					&& id != StringConverter::ToSingle (static_cast <uint64> (realUserId));
		}
		// Preserve metadata discovery for legacy paths: an ACL may grant
		// traversal despite a foreign-owned parent with mode 0700.
		return false;
	}
#endif

#ifdef TC_LINUX
	static string GetTmpUser ();
	static bool GetLinuxKernelVersion (int &kernelMajor, int &kernelMinor);
	static bool IsLinuxKernelModuleLoaded (const string &moduleName);
	static bool IsLinuxKernelVersionAtLeast (int major, int minor);
	static bool IsNtfsReadWriteKernelModuleAvailable ();
	static bool SamePath (const string& path1, const string& path2);
#endif

	// Struct to hold terminal emulator information
	struct TerminalInfo {
		const char* name;
		const char** args;
		const char** dependency_path;
	};

	// Popular terminal emulators data and arguments
	static const char* xterm_args[] = {"-T", "fsck", "-e", NULL};

	static const char* gnome_args[] = {"--title", "fsck", "--", "sh", "-c", NULL};
	static const char* gnome_deps[] = {"dbus-launch", NULL};

	static const char* konsole_args[] = {"--hold", "-p", "tabtitle=fsck", "-e", "sh", "-c", NULL};
	static const char* xfce4_args[] = {"--title=fsck", "-x", "sh", "-c", NULL};
	static const char* mate_args[] = {"--title", "fsck", "--", "sh", "-c", NULL};
	static const char* lxterminal_args[] = {"--title=fsck", "-e", "sh", "-c", NULL};
	static const char* terminator_args[] = {"-T", "fsck", "-x", "sh", "-c", NULL};
	static const char* urxvt_args[] = {"-title", "fsck", "-e", "sh", "-c", NULL};
	static const char* st_args[] = {"-t", "fsck", "-e", "sh", "-c", NULL};

	// List of popular terminal emulators
	static const TerminalInfo TERMINALS[] = {
		{"xterm", xterm_args, NULL},
		{"gnome-terminal", gnome_args, gnome_deps},
		{"konsole", konsole_args, NULL},
		{"xfce4-terminal", xfce4_args, NULL},
		{"mate-terminal", mate_args, NULL},
		{"lxterminal", lxterminal_args, NULL},
		{"terminator", terminator_args, NULL},
		{"urxvt", urxvt_args, NULL},
		{"st", st_args, NULL},
		{NULL, NULL, NULL}
	};

#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 4 && __GNUC_MINOR__ < 5
	static bool InitializeCoreUnixProcessState ()
	{
		signal (SIGPIPE, SIG_IGN);
		char *loc = setlocale (LC_ALL, "");
		if (!loc || string (loc) == "C") setlocale (LC_ALL, "en_US.UTF-8");
		return true;
	}
#endif

	CoreUnix::CoreUnix ()
	{
		// Additional read-only core instances may be created for GUI discovery.
		// Locale and signal disposition are process state, not instance state.
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 4 && __GNUC_MINOR__ < 5
		static const bool initialized = InitializeCoreUnixProcessState ();
#else
		static const bool initialized = [] () {
			signal (SIGPIPE, SIG_IGN);
			char *loc = setlocale (LC_ALL, "");
			if (!loc || string (loc) == "C") setlocale (LC_ALL, "en_US.UTF-8");
			return true;
		} ();
#endif
		(void) initialized;
	}

	CoreUnix::~CoreUnix ()
	{
	}

	void CoreUnix::CheckFilesystem (shared_ptr <VolumeInfo> mountedVolume, bool repair) const
	{
		if (!mountedVolume->MountPoint.IsEmpty())
			DismountFilesystem (mountedVolume->MountPoint, false);

		// Find system fsck first
		std::string errorMsg;
		std::string fsckPath = Process::FindSystemBinary("fsck", errorMsg);
		if (fsckPath.empty()) {
			throw SystemException(SRC_POS, errorMsg);
		}

		list <string> args;

		string xargs = fsckPath + " ";  // Use absolute fsck path

#ifdef TC_LINUX
		if (!repair)
			xargs += "-n ";
		else
			xargs += "-r ";
#endif

		xargs += string (mountedVolume->VirtualDevice) + "; echo '[Done]'; read W";
		// Try each terminal
		for (const TerminalInfo* term = TERMINALS; term->name != NULL; ++term) {
			errno = 0;
			std::string termPath = Process::FindSystemBinary(term->name, errorMsg);
			if (termPath.length() > 0) {
				// check dependencies
				if (term->dependency_path) {
					bool depFound = true;
					for (const char** dep = term->dependency_path; *dep != NULL; ++dep) {
						string depPath = Process::FindSystemBinary(*dep, errorMsg);
						if (depPath.empty()) {
							depFound = false;
							break;
						}
					}

					if (!depFound) {
						continue; // dependency not found, skip 
					}
				}

				// Build args
				std::list<std::string> args;
				for (const char** arg = term->args; *arg != NULL; ++arg) {
					args.push_back(*arg);
				}
				args.push_back(xargs);

				try {
					Process::Execute (termPath, args, 1000);
					return;
				}
				catch (TimeOut&) {
					return;
				}
				catch (SystemException&) {
					// Continue to next terminal
				}
			}
		}

		throw TerminalNotFound();
	}

	void CoreUnix::DismountFilesystem (const DirectoryPath &mountPoint, bool force) const
	{
		list <string> args;

#ifdef TC_MACOSX
		if (force)
			args.push_back ("-f");
#endif
		args.push_back ("--");
		args.push_back (mountPoint);

		Process::Execute ("umount", args);
	}

#ifdef TC_LINUX
	void CoreUnix::DismountFilesystemLazy (const DirectoryPath &mountPoint) const
	{
		list <string> args;
		args.push_back ("-l");
		args.push_back ("--");
		args.push_back (mountPoint);

		Process::Execute ("umount", args);
	}
#endif

	shared_ptr <VolumeInfo> CoreUnix::DismountVolume (shared_ptr <VolumeInfo> mountedVolume, bool ignoreOpenFiles, bool syncVolumeInfo)
	{
		if (!mountedVolume->MountPoint.IsEmpty())
		{
#ifdef TC_LINUX
			try
			{
				DismountFilesystem (mountedVolume->MountPoint, ignoreOpenFiles);
			}
			catch (ExecutedProcessFailed &e)
			{
				throw FilesystemDismountFailed (e);
			}
#else
			DismountFilesystem (mountedVolume->MountPoint, ignoreOpenFiles);
#endif

			// Delete mount directory if a default path has been used
			if (GetDefaultMountPointSlot (mountedVolume->MountPoint) != 0)
				mountedVolume->MountPoint.Delete();
		}

		try
		{
			DismountNativeVolume (mountedVolume);
		}
#ifdef TC_LINUX
		catch (ExecutedProcessFailed &e)
		{
			throw FilesystemDismountFailed (e);
		}
#endif
		catch (NotApplicable &) { }

		// On Linux, DismountNativeVolume detaches the loop device once it is verified to belong to the volume
#ifndef TC_LINUX
		if (!mountedVolume->LoopDevice.IsEmpty())
		{
			try
			{
				DetachLoopDevice (mountedVolume->LoopDevice);
			}
			catch (ExecutedProcessFailed&) { }
		}
#endif

		if (syncVolumeInfo || mountedVolume->Protection == VolumeProtection::HiddenVolumeReadOnly)
		{
			sync();
			VolumeInfoList ml = GetMountedVolumes (mountedVolume->Path);

			if (ml.size() > 0)
				mountedVolume = ml.front();
		}

		list <string> args;
		args.push_back ("--");
		args.push_back (mountedVolume->AuxMountPoint);

		for (int t = 0; true; t++)
		{
			try
			{
				Process::Execute ("umount", args);
				break;
			}
			catch (ExecutedProcessFailed &e)
			{
				if (t > 10)
#ifdef TC_LINUX
					throw FilesystemDismountFailed (e);
#else
					throw;
#endif
				Thread::Sleep (200);
			}
		}

		try
		{
			mountedVolume->AuxMountPoint.Delete();
		}
		catch (...)	{ }

		VolumeEventArgs eventArgs (mountedVolume);
		VolumeDismountedEvent.Raise (eventArgs);

		return mountedVolume;
	}

#ifdef TC_LINUX
	shared_ptr <VolumeInfo> CoreUnix::EmergencyDismountVolume (shared_ptr <VolumeInfo> mountedVolume)
	{
		unique_ptr <Exception> firstException;

		if (!mountedVolume->MountPoint.IsEmpty())
		{
			bool mountPointMounted = true;
			bool mountPointDetached = false;

			try
			{
				mountPointMounted = !GetMountedFilesystems (DevicePath(), mountedVolume->MountPoint).empty();
			}
			catch (...) { }

			if (mountPointMounted)
			{
				try
				{
					DismountFilesystemLazy (mountedVolume->MountPoint);
					mountPointDetached = true;
				}
				catch (Exception &e)
				{
					if (!firstException.get())
						firstException.reset (e.CloneNew());
				}
			}

			if ((!mountPointMounted || mountPointDetached) && GetDefaultMountPointSlot (mountedVolume->MountPoint) != 0)
			{
				try
				{
					mountedVolume->MountPoint.Delete();
				}
				catch (...) { }
			}
		}

		try
		{
			DismountNativeVolumeDeferred (mountedVolume);
		}
		catch (NotApplicable&) { }
		catch (Exception &e)
		{
			if (!firstException.get())
				firstException.reset (e.CloneNew());
		}

		if (!mountedVolume->AuxMountPoint.IsEmpty())
		{
			bool auxMountPointMounted = true;
			bool auxMountPointDetached = false;

			try
			{
				auxMountPointMounted = !GetMountedFilesystems (DevicePath(), mountedVolume->AuxMountPoint).empty();
			}
			catch (...) { }

			if (auxMountPointMounted)
			{
				list <string> args;
				args.push_back ("--");
				args.push_back (mountedVolume->AuxMountPoint);

				try
				{
					for (int t = 0; true; t++)
					{
						try
						{
							Process::Execute ("umount", args);
							auxMountPointDetached = true;
							break;
						}
						catch (ExecutedProcessFailed&)
						{
							if (t > 10)
								throw;
							Thread::Sleep (200);
						}
					}
				}
				catch (ExecutedProcessFailed&)
				{
					try
					{
						DismountFilesystemLazy (mountedVolume->AuxMountPoint);
						auxMountPointDetached = true;
					}
					catch (Exception &e)
					{
						if (!firstException.get())
							firstException.reset (e.CloneNew());
					}
				}
				catch (Exception &e)
				{
					if (!firstException.get())
						firstException.reset (e.CloneNew());
				}
			}

			if (!auxMountPointMounted || auxMountPointDetached)
			{
				try
				{
					mountedVolume->AuxMountPoint.Delete();
				}
				catch (...) { }
			}
		}

		if (firstException.get())
			firstException->Throw();

		VolumeEventArgs eventArgs (mountedVolume);
		VolumeDismountedEvent.Raise (eventArgs);

		return mountedVolume;
	}
#endif

	bool CoreUnix::FilesystemSupportsLargeFiles (const FilePath &filePath) const
	{
		string path = filePath;
		size_t pos;

		while ((pos = path.find_last_of ('/')) != string::npos)
		{
			path = path.substr (0, pos);

			if (path.empty())
				break;

			try
			{
				MountedFilesystemList filesystems = GetMountedFilesystems (DevicePath(), path);
				if (!filesystems.empty())
				{
					const MountedFilesystem &fs = *filesystems.front();

					if (fs.Type == "fat"
						|| fs.Type == "fat32"
						|| fs.Type == "vfat"
						|| fs.Type == "fatfs"
						|| fs.Type == "msdos"
						|| fs.Type == "msdosfs"
						|| fs.Type == "umsdos"
						|| fs.Type == "dos"
						|| fs.Type == "dosfs"
						|| fs.Type == "pcfs"
						)
					{
						return false;
					}

					return true;
				}
			}
			catch (...) { }
		}

		return true;	// Prevent errors if the filesystem cannot be identified
	}

	bool CoreUnix::FilesystemSupportsUnixPermissions (const DevicePath &devicePath) const
	{
		File device;
		device.Open (devicePath);

		Buffer bootSector (device.GetDeviceSectorSize());
		device.SeekAt (0);
		device.ReadCompleteBuffer (bootSector);

		uint8 *b = bootSector.Ptr();

		return memcmp (b + 3,  "NTFS", 4) != 0
			&& memcmp (b + 54, "FAT", 3) != 0
			&& memcmp (b + 82, "FAT32", 5) != 0
			&& memcmp (b + 3,  "EXFAT", 5) != 0;
	}

	string CoreUnix::GetDefaultMountPointPrefix () const
	{
		const char *envPrefix = getenv ("VERACRYPT_MOUNT_PREFIX");
		if (envPrefix && !string (envPrefix).empty())
			return envPrefix;

		if (FilesystemPath ("/media").IsDirectory())
			return "/media/veracrypt";
#ifdef TC_LINUX
		if (FilesystemPath ("/run/media").IsDirectory())
			return "/run/media/veracrypt";
#endif
		if (FilesystemPath ("/mnt").IsDirectory())
			return "/mnt/veracrypt";

		return GetTempDirectory() + "/veracrypt_mnt";
	}

	uint32 CoreUnix::GetDeviceSectorSize (const DevicePath &devicePath) const
	{
		File dev;
		dev.Open (devicePath);
		return dev.GetDeviceSectorSize();
	}

	uint64 CoreUnix::GetDeviceSize (const DevicePath &devicePath) const
	{
		File dev;
		dev.Open (devicePath);
		return dev.Length();
	}

	DirectoryPath CoreUnix::GetDeviceMountPoint (const DevicePath &devicePath) const
	{
		DevicePath devPath = devicePath;
#ifdef TC_MACOSX
		if (string (devPath).find ("/dev/rdisk") != string::npos)
			devPath = string ("/dev/") + string (devicePath).substr (6);
#endif
		MountedFilesystemList mountedFilesystems = GetMountedFilesystems (devPath);

		if (mountedFilesystems.size() < 1)
			return DirectoryPath();

		return mountedFilesystems.front()->MountPoint;
	}

	shared_ptr <VolumeInfo> CoreUnix::ReadAuxiliaryVolumeInfo (const DirectoryPath &auxMountPoint)
	{
		File control;
		control.Open (string (auxMountPoint) + FuseService::GetControlPath());
		Buffer buffer (8192);
		string data;
		for (uint64 count; (count = control.Read (buffer)) != 0; )
		{
			if (data.size() + count > 1024 * 1024) throw ParameterTooLarge (SRC_POS);
			data.append (reinterpret_cast <const char *> (buffer.Ptr()), count);
		}
		shared_ptr <Stream> stream (new MemoryStream (ConstBufferPtr (reinterpret_cast <const uint8 *> (data.data()), data.size())));
		shared_ptr <VolumeInfo> volume = Serializable::DeserializeNew <VolumeInfo> (stream);
		volume->AuxMountPoint = auxMountPoint;
		return volume;
	}

	VolumeInfoList CoreUnix::GetMountedVolumes (const VolumePath &volumePath) const
	{
		VolumeDiscoveryResult result = GetMountedVolumesWithStatus (volumePath);
		if (!result.IsComplete()) throw VolumeDiscoveryFailed (SRC_POS, wstring (result.UnresolvedMounts.front()));
		return result.Volumes;
	}

	VolumeDiscoveryResult CoreUnix::GetMountedVolumesWithStatus (const VolumePath &volumePath) const
	{
		VolumeDiscoveryResult result;
		VolumeInfoList &volumes = result.Volumes;

		foreach_ref (const MountedFilesystem &mf, GetMountedFilesystems ())
		{
#ifdef TC_MACOSX
			if (!mf.IsAuxiliaryMountCandidate (GetFuseMountDirPrefix(), getuid(), GetRealUserId()))
#else
			if (string (mf.MountPoint).find (GetFuseMountDirPrefix()) == string::npos)
#endif
				continue;

#if defined(TC_MACOSX) && defined(VC_MACOSX_FUSET)
			// Elevated SMB mounts have a root mount-table owner. Their private
			// parent identifies the user; an inaccessible foreign mount is not
			// an unresolved mount of the current user.
			if (IsOtherUsersFuseTAuxiliaryMount (mf, getuid(), GetRealUserId()))
				continue;
#endif

			shared_ptr <VolumeInfo> mountedVol;
			// Introduce a retry mechanism with a timeout for control file access.
			// The list is already filtered to VeraCrypt auxiliary mounts; in
			// FUSE-T builds, the mount table device name varies by backend.
#ifdef VC_MACOSX_FUSET
			int controlFileRetries = volumePath.IsEmpty() ? 1 : 10; // Up to 10 attempts with 500ms sleeps for specific volume lookups
			string controlFileError;
			while (!mountedVol && (controlFileRetries-- > 0))
#endif
			{
				try 
				{
					mountedVol = ReadAuxiliaryVolumeInfo (mf.MountPoint);
				}
				catch (const std::exception& e)
				{
#ifdef VC_MACOSX_FUSET
					controlFileError = StringConverter::ToSingle (StringConverter::ToExceptionString (e));
					if (controlFileRetries > 0)
					{
						// FUSE-T's SMB backend can briefly expose the auxiliary mount
						// before the control file is readable and deserializable.
						Thread::Sleep (500);
					}
#else
					(void) e;
#endif
				}
#ifdef VC_MACOSX_FUSET
				catch (...)
				{
					controlFileError = "unknown exception";
					if (controlFileRetries > 0)
					{
						// FUSE-T's SMB backend can briefly expose the auxiliary mount
						// before the control file is readable and deserializable.
						Thread::Sleep (500);
					}
				}
#endif
			}

			if (!mountedVol)
			{
#ifdef VC_MACOSX_FUSET
				if (!volumePath.IsEmpty())
				{
					stringstream logMessage;
					logMessage << "Failed to read VeraCrypt auxiliary mount control file after retries: "
						<< string (mf.MountPoint) << FuseService::GetControlPath();
					if (!controlFileError.empty())
						logMessage << ": " << controlFileError;
					SystemLog::WriteError (logMessage.str());
				}
#endif
#ifdef TC_MACOSX
				result.UnresolvedMounts.push_back (mf.MountPoint);
#endif
				continue;
			}

			if (!volumePath.IsEmpty() && wstring (mountedVol->Path).compare (volumePath) != 0)
				continue;

			mountedVol->AuxMountPoint = mf.MountPoint;

#ifndef TC_MACOSX
			// Recorded devices may have been released and reused since
			UpdateMountedVolumeInfo (mountedVol);

			if (mountedVol->MountPoint.IsEmpty() && !mountedVol->VirtualDevice.IsEmpty())
			{
				MountedFilesystemList mpl = GetMountedFilesystems (mountedVol->VirtualDevice);

				if (mpl.size() > 0)
					mountedVol->MountPoint = mpl.front()->MountPoint;
			}
#endif

			volumes.push_back (mountedVol);

			if (!volumePath.IsEmpty())
				break;
		}

#ifdef TC_MACOSX
		UpdateMountedVolumesInfo (volumes);
#endif
		return result;
	}

#ifdef TC_MACOSX
	void CoreUnix::UpdateMountedVolumesInfo (VolumeInfoList &volumes) const
	{
		foreach (shared_ptr <VolumeInfo> volume, volumes)
			UpdateMountedVolumeInfo (volume);
	}
#endif

	gid_t CoreUnix::GetRealGroupId () const
	{
		const char *env = getenv ("SUDO_GID");
		if (env)
		{
			try
			{
				string s (env);
				return static_cast <gid_t> (StringConverter::ToUInt64 (s));
			}
			catch (...) { }
		}

		gid_t doasGid;
		if (GetDoasUserIds (nullptr, &doasGid))
			return doasGid;

		return getgid();
	}

	uid_t CoreUnix::GetRealUserId () const
	{
		const char *env = getenv ("SUDO_UID");
		if (env)
		{
			try
			{
				string s (env);
				return static_cast <uid_t> (StringConverter::ToUInt64 (s));
			}
			catch (...) { }
		}

		uid_t doasUid;
		if (GetDoasUserIds (&doasUid, nullptr))
			return doasUid;

		return getuid();
	}

	string CoreUnix::GetTempDirectory () const
	{
		const char *tmpdir = getenv ("TMPDIR");
		string envDir = tmpdir ? tmpdir : "/tmp";

#ifdef TC_LINUX
		/*
		 * If pam_tmpdir.so is in use, a different temporary directory is
		 * allocated for each user ID. We need to mount to the directory used
		 * by the non-root user.
		 */
		if (getuid () == 0 && envDir.size () >= 2
			&& envDir.substr (envDir.size () - 2) == "/0") {
			string tmpuser = GetTmpUser ();
			if (SamePath (envDir, tmpuser + "/0")) {
				/* Substitute the sudo'ing user for 0 */
				char uid[40];
				FILE *fp = fopen ("/proc/self/loginuid", "r");
				if (fp != NULL) {
					if (fgets (uid, sizeof (uid), fp) != nullptr) {
						envDir = tmpuser + "/" + uid;
					}
					fclose (fp);
				}
			}
		}
#endif

		return envDir;
	}

#ifdef TC_LINUX
	static string GetTmpUser ()
	{
		string tmpuser = "/tmp/user";
		FILE *fp = fopen ("/etc/security/tmpdir.conf", "r");
		if (fp == NULL) {
			return tmpuser;
		}
		while (true) {
			/* Parses the same way as pam_tmpdir */
			char line[1024];
			if (fgets (line, sizeof (line), fp) == nullptr) {
				break;
			}
			if (line[0] == '#') {
				continue;
			}
			size_t len = strlen (line);
			if (len > 0 && line[len-1] == '\n') {
				line[len-1] = '\0';
			}
			char *eq = strchr (line, '=');
			if (eq == nullptr) {
				continue;
			}
			*eq = '\0';
			const char *key = line;
			const char *value = eq + 1;
			if (strcmp (key, "tmpdir") == 0) {
				tmpuser = value;
				break;
			}
		}
		fclose (fp);
		return tmpuser;
	}

	static bool SamePath (const string& path1, const string& path2)
	{
		size_t i1 = 0;
		size_t i2 = 0;
		while (i1 < path1.size () && i2 < path2.size ()) {
			if (path1[i1] != path2[i2]) {
				return false;
			}
			/* Any two substrings consisting entirely of slashes compare equal */
			if (path1[i1] == '/') {
				while (i1 < path1.size () && path1[i1] == '/') {
					++i1;
				}
				while (i2 < path2.size () && path2[i2] == '/') {
					++i2;
				}
			}
			else
			{
				++i1;
				++i2;
			}
		}
		return (i1 == path1.size () && i2 == path2.size ());
	}
#endif

	bool CoreUnix::IsMountPointAvailable (const DirectoryPath &mountPoint) const
	{
		return GetMountedFilesystems (DevicePath(), mountPoint).size() == 0;
	}

#ifdef TC_LINUX
	static bool GetLinuxKernelVersion (int &kernelMajor, int &kernelMinor)
	{
		struct utsname kernelInfo;
		if (uname (&kernelInfo) != 0)
			return false;

		kernelMajor = 0;
		kernelMinor = 0;
		int versionFields = sscanf (kernelInfo.release, "%d.%d", &kernelMajor, &kernelMinor);

		if (versionFields < 1)
			return false;

		return true;
	}

	static bool IsLinuxKernelVersionAtLeast (int major, int minor)
	{
		int kernelMajor = 0;
		int kernelMinor = 0;
		if (!GetLinuxKernelVersion (kernelMajor, kernelMinor))
			return false;

		return kernelMajor > major || (kernelMajor == major && kernelMinor >= minor);
	}

	static bool IsLinuxKernelModuleLoaded (const string &moduleName)
	{
		string modulePath = "/sys/module/" + moduleName;
		struct stat moduleStat;
		return stat (modulePath.c_str(), &moduleStat) == 0 && S_ISDIR (moduleStat.st_mode);
	}

	static bool IsNtfsReadWriteKernelModuleAvailable ()
	{
		list <string> args;
		args.push_back ("-F");
		args.push_back ("description");
		args.push_back ("ntfs");

		try
		{
			string description = StringConverter::ToLower (StringConverter::Trim (Process::Execute ("modinfo", args, 2000)));
			// The upstream fs/ntfs module reports "NTFS read-write filesystem driver".
			// ntfs3 compatibility aliases report different wording, such as read/write.
			return description.find ("ntfs") != string::npos
				&& description.find ("read-write") != string::npos
				&& description.find ("filesystem driver") != string::npos;
		}
		catch (...) { }

		return false;
	}

	bool CoreUnix::IsNtfsReadWriteKernelFilesystemTypeAvailable () const
	{
		if (!IsNtfsReadWriteKernelModuleAvailable ())
			return false;

		if (!IsLinuxKernelModuleLoaded ("ntfs"))
		{
			list <string> args;
			args.push_back ("-q");
			args.push_back ("-b");
			args.push_back ("ntfs");

			try
			{
				Process::Execute ("modprobe", args, 5000);
			}
			catch (...) { }
		}

		return IsLinuxKernelModuleLoaded ("ntfs") && IsFilesystemTypeRegistered ("ntfs");
	}

	string CoreUnix::DetectFilesystemType (const DevicePath &devicePath) const
	{
		list <string> args;
		args.push_back ("-p");
		args.push_back ("-o");
		args.push_back ("value");
		args.push_back ("-s");
		args.push_back ("TYPE");
		args.push_back ("--");
		args.push_back (devicePath);

		try
		{
			return StringConverter::ToLower (StringConverter::Trim (Process::Execute ("blkid", args, 2000)));
		}
		catch (...)
		{
			return string();
		}
	}

	bool CoreUnix::IsFilesystemTypeRegistered (const string &filesystemType) const
	{
		FILE *procFilesystems = fopen ("/proc/filesystems", "r");
		if (!procFilesystems)
			return false;

		bool registered = false;
		char line[256];
		finally_do_arg (FILE *, procFilesystems, fclose (finally_arg););

		while (fgets (line, sizeof (line), procFilesystems))
		{
			string entry = StringConverter::Trim (line);
			size_t separator = entry.find_last_of (" \t");

			if (separator != string::npos)
				entry = entry.substr (separator + 1);

			if (entry == filesystemType)
			{
				registered = true;
				break;
			}
		}

		return registered;
	}

	bool CoreUnix::IsKernelFilesystemTypeAvailable (const string &filesystemType) const
	{
		if (IsFilesystemTypeRegistered (filesystemType))
			return true;

		// This is only used from mount-time paths that run with root-equivalent privileges.
		// If a future unprivileged caller uses it, modprobe is expected to fail silently here.
		list <string> moduleNames;
		moduleNames.push_back (filesystemType);
		moduleNames.push_back ("fs-" + filesystemType);

		foreach (const string &moduleName, moduleNames)
		{
			list <string> args;
			args.push_back ("-q");
			args.push_back ("-b");
			args.push_back (moduleName);

			try
			{
				Process::Execute ("modprobe", args, 5000);
			}
			catch (...) { }

			if (IsFilesystemTypeRegistered (filesystemType))
				return true;
		}

		return false;
	}

	string CoreUnix::SelectNtfsKernelFilesystemType () const
	{
		bool kernelHasStandaloneNtfs = IsLinuxKernelVersionAtLeast (7, 1);

		// Linux 6.9-7.0 may expose an "ntfs" compatibility alias from ntfs3,
		// but that legacy mount path is forced read-only. Only use "ntfs" where
		// the standalone read/write in-kernel driver is expected upstream, or when
		// module metadata and /sys/module positively identify a loaded backport as
		// the modern driver. Do not trust a pre-existing "ntfs" registration on
		// pre-7.1 kernels; it may belong to ntfs3's read-only compatibility path.
		if (!kernelHasStandaloneNtfs && IsNtfsReadWriteKernelFilesystemTypeAvailable ())
			return "ntfs";

		if (kernelHasStandaloneNtfs && IsKernelFilesystemTypeAvailable ("ntfs"))
			return "ntfs";

		if (IsKernelFilesystemTypeAvailable ("ntfs3"))
			return "ntfs3";

		throw KernelNtfsDriverUnavailable (SRC_POS);
	}

	string CoreUnix::SelectExfatKernelFilesystemType () const
	{
		// Require the mainline fs/exfat driver (5.7+); older kernels may register
		// "exfat" via the staging driver or a vendor backport instead.
		if (IsLinuxKernelVersionAtLeast (5, 7) && IsKernelFilesystemTypeAvailable ("exfat"))
			return "exfat";

		throw KernelExfatDriverUnavailable (SRC_POS);
	}

	void CoreUnix::ResolveKernelMountOptions (const DevicePath &devicePath, bool mountNtfsWithKernelDriver, bool mountExfatWithKernelDriver,
		wstring &filesystemType, bool &internalMountOnly) const
	{
		// Must stay after OpenVolume(): batch mount scans rely on Kernel*DriverUnavailable
		// meaning the supplied credentials already unlocked this volume.
		string requestedFilesystemType = StringConverter::ToLower (StringConverter::ToSingle (filesystemType));

		if (requestedFilesystemType == "ntfs3")
		{
			// mount.ntfs3 helpers are not required; -i keeps mount(8) on the kernel path.
			internalMountOnly = true;
			return;
		}

		if (requestedFilesystemType == "kernel-ntfs" || requestedFilesystemType == "ntfs-kernel")
		{
			filesystemType = StringConverter::ToWide (SelectNtfsKernelFilesystemType());
			internalMountOnly = true;
			return;
		}

		// No ntfs3-style alias case here: exFAT's kernel driver name is just "exfat".
		if (requestedFilesystemType == "kernel-exfat" || requestedFilesystemType == "exfat-kernel")
		{
			filesystemType = StringConverter::ToWide (SelectExfatKernelFilesystemType());
			internalMountOnly = true;
			return;
		}

		if (!filesystemType.empty() || (!mountNtfsWithKernelDriver && !mountExfatWithKernelDriver))
			return;

		string detectedFilesystemType = DetectFilesystemType (devicePath);

		if (mountNtfsWithKernelDriver && detectedFilesystemType == "ntfs")
		{
			filesystemType = StringConverter::ToWide (SelectNtfsKernelFilesystemType());
			internalMountOnly = true;
		}
		else if (mountExfatWithKernelDriver && detectedFilesystemType == "exfat")
		{
			filesystemType = StringConverter::ToWide (SelectExfatKernelFilesystemType());
			internalMountOnly = true;
		}
	}

	string CoreUnix::DetectLinuxMountFallbackFilesystemType (const DevicePath &devicePath) const
	{
		string detectedFilesystemType = DetectFilesystemType (devicePath);

		if (detectedFilesystemType == "vfat" || detectedFilesystemType == "exfat" || detectedFilesystemType == "msdos")
			return detectedFilesystemType;

		if (detectedFilesystemType == "fat")
			return "vfat";

		return string();
	}

	void CoreUnix::MountFilesystemWithFallback (const DevicePath &devicePath, const DirectoryPath &mountPoint,
		const string &filesystemType, bool allowFilesystemTypeFallback, bool readOnly,
		const string &systemMountOptions, bool internalMountOnly) const
	{
		try
		{
			MountFilesystem (devicePath, mountPoint, filesystemType, readOnly, systemMountOptions, internalMountOnly);
		}
		catch (ExecutedProcessFailed&)
		{
			if (!allowFilesystemTypeFallback || !filesystemType.empty() || internalMountOnly)
				throw;

			string fallbackFilesystemType = DetectLinuxMountFallbackFilesystemType (devicePath);
			if (fallbackFilesystemType.empty())
				throw;

			MountFilesystem (devicePath, mountPoint, fallbackFilesystemType, readOnly, systemMountOptions, false);
		}
	}
#endif

	void CoreUnix::MountFilesystem (const DevicePath &devicePath, const DirectoryPath &mountPoint, const string &filesystemType, bool readOnly, const string &systemMountOptions, bool internalMountOnly) const
	{
		if (GetMountedFilesystems (DevicePath(), mountPoint).size() > 0)
			throw MountPointUnavailable (SRC_POS);

		list <string> args;
		string options;

		if (internalMountOnly)
			args.push_back ("-i");

		if (!filesystemType.empty())
		{
#ifdef TC_SOLARIS
			args.push_back ("-F");
#else
			args.push_back ("-t");
#endif
			args.push_back (filesystemType);
		}

		if (readOnly)
			options = "-oro";

		if (!systemMountOptions.empty())
		{
			if (options.empty())
				options = "-o";
			else
				options += ",";

			options += systemMountOptions;
		}

		if (!options.empty())
			args.push_back (options);

		args.push_back ("--");
		args.push_back (devicePath);
		args.push_back (mountPoint);

		Process::Execute ("mount", args);
	}

	VolumeSlotNumber CoreUnix::GetDefaultMountPointSlot (const DirectoryPath &mountPoint) const
	{
		string path (mountPoint);
		while (!path.empty() && path[path.size() - 1] == '/')
			path.erase (path.size() - 1);
		const string prefix = GetDefaultMountPointPrefix();
		if (path.compare (0, prefix.size(), prefix) != 0)
			return 0;
		const string number = path.substr (prefix.size());
		if (number.empty() || number[0] == '0' || number.find_first_not_of ("0123456789") != string::npos)
			return 0;
		try
		{
			const VolumeSlotNumber slot = StringConverter::ToUInt32 (number);
			return IsSlotNumberValid (slot) ? slot : 0;
		}
		catch (...) { return 0; }
	}

	VolumeSlotNumber CoreUnix::MountPointToSlotNumber (const DirectoryPath &mountPoint) const
	{
		const VolumeSlotNumber slot = GetDefaultMountPointSlot (mountPoint);
		return slot != 0 ? slot : GetFirstFreeSlotNumber();
	}

	void CoreUnix::ValidateMountPoint (const DirectoryPath &mountPoint) const
	{
		if (IsProtectedSystemDirectory (mountPoint))
			throw MountPointBlocked (SRC_POS);
		if (!GetAllowInsecureMount() && IsDirectoryOnUserPath (mountPoint))
			throw MountPointNotAllowed (SRC_POS);
	}

#ifdef TC_LINUX
	// Opens the lock file 'name' in the lock directory, which must belong to the
	// effective user (root, /var/run/veracrypt) and be writable only by it. The
	// locks are taken with flock, so they last until the last copy of the
	// descriptor is closed: the copy that the FUSE service inherits lasts until it
	// exits.
	static int OpenMountLockFile (const string &lockDirectory, const string &name)
	{
		throw_sys_sub_if (mkdir (lockDirectory.c_str(), S_IRWXU) == -1 && errno != EEXIST, lockDirectory);

		// Keep using the directory that was checked
		int directoryFd = open (lockDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		throw_sys_sub_if (directoryFd == -1, lockDirectory);
		finally_do_arg (int, directoryFd, { close (finally_arg); });

		struct stat directoryInfo;
		throw_sys_sub_if (fstat (directoryFd, &directoryInfo) == -1, lockDirectory);
		if (directoryInfo.st_uid != geteuid() || (directoryInfo.st_mode & (S_IWGRP | S_IWOTH)))
		{
			errno = EPERM;
			throw SystemException (SRC_POS, lockDirectory + ": the directory must belong to the user running VeraCrypt and be writable only by it.");
		}

		int fd = openat (directoryFd, name.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR);
		throw_sys_sub_if (fd == -1, lockDirectory + "/" + name);
		return fd;
	}

	static bool IsSameFile (const struct stat &a, const struct stat &b)
	{
		if (S_ISBLK (a.st_mode) || S_ISBLK (b.st_mode))
			return S_ISBLK (a.st_mode) && S_ISBLK (b.st_mode) && a.st_rdev == b.st_rdev;

		return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
	}

	// Throws VolumeAlreadyMounted if the volume is in use, or another exception if
	// that cannot be established. Returns a descriptor holding an exclusive lock
	// for the volume, which the FUSE service inherits.
	static int LockVolumeIdentity (const CoreUnix &core, const struct stat &volumeInfo)
	{
		// With kernel crypto, a device-mapper device can keep using the volume
		// after the FUSE service of an emergency dismount has exited
		if (core.IsVolumeUsedByKernelDevice (volumeInfo))
			throw VolumeAlreadyMounted (SRC_POS);

		stringstream lockName;
		lockName << hex;
		if (S_ISBLK (volumeInfo.st_mode))
			lockName << "device-" << (uint64) volumeInfo.st_rdev;
		else
			lockName << "file-" << (uint64) volumeInfo.st_dev << "-" << (uint64) volumeInfo.st_ino;

		int fd = OpenMountLockFile (core.GetMountLockDirectory(), lockName.str());
		bool locked = false;
		finally_do_arg2 (int, fd, bool &, locked, { if (!finally_arg2) close (finally_arg); });

		for (int t = 0; flock (fd, LOCK_EX | LOCK_NB) == -1; t++)
		{
			const int error = errno;
			if (error == EINTR)
				continue;

			if (error != EWOULDBLOCK)
			{
				errno = error;
				throw SystemException (SRC_POS, lockName.str());
			}

			if (t >= 100)
				throw VolumeAlreadyMounted (SRC_POS);

			// Mounted under another path: refuse without waiting
			if (t == 0)
			{
				foreach_ref (const VolumeInfo &mounted, core.GetMountedVolumes())
				{
					struct stat mountedInfo;
					if (stat (string (mounted.Path).c_str(), &mountedInfo) == 0 && IsSameFile (mountedInfo, volumeInfo))
						throw VolumeAlreadyMounted (SRC_POS);
				}
			}

			// A service that has just been dismounted normally may still be exiting
			Thread::Sleep (100);
		}

		// Another mount may have finished, and been dismounted in an emergency,
		// while this one was waiting
		if (core.IsVolumeUsedByKernelDevice (volumeInfo))
			throw VolumeAlreadyMounted (SRC_POS);

		locked = true;
		return fd;
	}

	// Returns -1 only for a read-only mount whose volume cannot be locked: a
	// writable mount is refused unless the volume is known not to be in use.
	static int LockVolumeForMount (const CoreUnix &core, const File &volumeFile, bool writable)
	{
		try
		{
			struct stat volumeInfo;
			core.GetVolumeIdentity (volumeFile, volumeInfo);
			return LockVolumeIdentity (core, volumeInfo);
		}
		catch (VolumeAlreadyMounted&)
		{
			throw;
		}
		catch (...)
		{
			if (writable)
				throw;
		}

		return -1;
	}
#endif

	shared_ptr <VolumeInfo> CoreUnix::MountVolume (MountOptions &options)
	{
		CoalesceSlotNumberAndMountPoint (options);

		if (IsVolumeMounted (*options.Path))
			throw VolumeAlreadyMounted (SRC_POS);

		if (options.MountPoint && !options.MountPoint->IsEmpty())
			ValidateMountPoint (*options.MountPoint);

		Cipher::EnableHwSupport (!options.NoHardwareCrypto);

		shared_ptr <Volume> volume;

		while (true)
		{
			try
			{
				volume = OpenVolume (
					options.Path,
					options.PreserveTimestamps,
					options.Password,
					options.Pim,
					options.Kdf,
					options.Keyfiles,
					options.EMVSupportEnabled,
					options.Protection,
					options.ProtectionPassword,
					options.ProtectionPim,
					options.ProtectionKdf,
					options.ProtectionKeyfiles,
					options.SharedAccessAllowed,
					VolumeType::Unknown,
					options.UseBackupHeaders,
					options.PartitionInSystemEncryptionScope
					);

				options.Password.reset();
			}
			catch (SystemException &e)
			{
				if (options.Protection != VolumeProtection::ReadOnly
					&& (e.GetErrorCode() == EROFS || e.GetErrorCode() == EACCES || e.GetErrorCode() == EPERM))
				{
					// Read-only filesystem
					options.Protection = VolumeProtection::ReadOnly;
					continue;
				}

				options.Password.reset();
				throw;
			}

			break;
		}

#ifdef TC_LINUX
		// An emergency dismount only detaches the file systems: the FUSE service
		// keeps the volume open after it has left the mount table, until the
		// last file on the volume is closed. Mounting the volume again meanwhile
		// would let two services write to it. The lock identifies the file that
		// was opened, whatever path or loop device leads to it.
		int volumeLock = LockVolumeForMount (*this, *volume->GetFile(), volume->GetProtectionType() != VolumeProtection::ReadOnly);
		finally_do_arg (int, volumeLock, { if (finally_arg != -1) close (finally_arg); });
#endif

		// Opening a partially encrypted system volume can force read-only
		// protection. Carry that effective mode into either mount backend.
		if (volume->GetProtectionType() == VolumeProtection::ReadOnly)
			options.Protection = VolumeProtection::ReadOnly;

		if (options.Path->IsDevice())
		{
			const uint32 devSectorSize = volume->GetFile()->GetDeviceSectorSize();
			const size_t volSectorSize = volume->GetSectorSize();
			if (devSectorSize != volSectorSize)
				throw DeviceSectorSizeMismatch (SRC_POS, StringConverter::ToWide(devSectorSize) + L" != " + StringConverter::ToWide((uint32) volSectorSize));
		}

		string fuseMountPoint;
#ifdef VC_MACOSX_FUSET
		// An older service may still be shutting down after its SMB mount has
		// disappeared. FUSE-T also uses the pathname during backend teardown,
		// so a replacement volume must have a different auxiliary path.
		// An elevated parent also needs trusted ancestors. Match the shutdown
		// socket's location instead of honoring a caller-controlled TMPDIR.
		const string auxiliaryParent = CreateFuseTAuxiliaryDirectory (geteuid() == 0 ? "/private/tmp" : GetTempDirectory(), GetRealUserId());
		// Cover failures before the service takes over, including child creation.
		// A live mount keeps this parent nonempty; its service removes it later.
		finally_do_arg (string, auxiliaryParent, { rmdir (finally_arg.c_str()); });
		string mountTemplate = auxiliaryParent + "/" + GetFuseMountDirPrefix() + "-XXXXXXXXXXXX";
		vector <char> mountDirectory (mountTemplate.begin(), mountTemplate.end());
		mountDirectory.push_back ('\0');
		throw_sys_if (mkdtemp (&mountDirectory[0]) == NULL);
		fuseMountPoint = &mountDirectory[0];
#else
		// Find a free mount point for FUSE service
		MountedFilesystemList mountedFilesystems = GetMountedFilesystems ();
		for (int i = 1; true; i++)
		{
			stringstream path;
			path << GetTempDirectory() << "/" << GetFuseMountDirPrefix() << i;
			FilesystemPath fsPath (path.str());

			bool inUse = false;

			foreach_ref (const MountedFilesystem &mf, mountedFilesystems)
			{
				if (mf.MountPoint == path.str())
				{
					inUse = true;
					break;
				}
			}

			if (!inUse)
			{
				try
				{
					if (fsPath.IsDirectory())
						fsPath.Delete();

					throw_sys_sub_if (mkdir (path.str().c_str(), S_IRUSR | S_IXUSR) == -1, path.str());

					fuseMountPoint = fsPath;
					break;
				}
				catch (...)
				{
					if (i > 255)
						throw TemporaryDirectoryFailure (SRC_POS, StringConverter::ToWide (path.str()));
				}
			}
		}
#endif

#ifdef VC_MACOSX_FUSET
		uint64 fuseServiceSerialInstanceNumber;
#endif

		try
		{
#ifdef VC_MACOSX_FUSET
			throw_sys_if (chmod (fuseMountPoint.c_str(), S_IRUSR | S_IXUSR) == -1);
#endif
#ifdef TC_MACOSX
			// FUSE canonicalizes its mount path. Give hdiutil the same path so
			// its inventory identifies the image even when TMPDIR is a symlink.
			char *canonicalPath = realpath (fuseMountPoint.c_str(), NULL);
			throw_sys_if (canonicalPath == NULL);
			finally_do_arg (char *, canonicalPath, { free (finally_arg); });
			fuseMountPoint = canonicalPath;
#endif
#ifdef VC_MACOSX_FUSET
			fuseServiceSerialInstanceNumber = FuseService::Mount (volume, options.SlotNumber, fuseMountPoint);
#else
			FuseService::Mount (volume, options.SlotNumber, fuseMountPoint);
#endif
		}
		catch (...)
		{
			try
			{
				DirectoryPath (fuseMountPoint).Delete();
			}
			catch (...) { }
			throw;
		}

		DevicePath mountedVirtualDevice;

		try
		{
			// Create a mount directory if a default path has been specified
			bool mountDirCreated = false;
			string mountPoint;
			try
			{
				if (!options.NoFilesystem && options.MountPoint)
				{
					mountPoint = *options.MountPoint;
					ValidateMountPoint (*options.MountPoint);

#ifndef TC_MACOSX
					if (GetDefaultMountPointSlot (*options.MountPoint) != 0 && !options.MountPoint->IsDirectory())
					{
						Directory::Create (*options.MountPoint);
						mountDirCreated = true;
						ValidateMountPoint (*options.MountPoint);
						try
						{
							throw_sys_sub_if (chown (mountPoint.c_str(), GetRealUserId(), GetRealGroupId()) == -1, mountPoint);
						} catch (ParameterIncorrect&) { }
					}
#endif
				}

				try
				{
					MountVolumeNative (volume, options, fuseMountPoint);
				}
				catch (NotApplicable&)
				{
					mountedVirtualDevice = MountAuxVolumeImage (fuseMountPoint, options);
				}
			}
			catch (...)
			{
				if (mountDirCreated)
					remove (mountPoint.c_str());
				throw;
			}

#ifndef TC_MACOSX
			// set again correct ownership of the mount point to avoid any issues
			if (!options.NoFilesystem && options.MountPoint)
			{
				mountPoint = *options.MountPoint;

				if (GetDefaultMountPointSlot (*options.MountPoint) != 0)
				{
					try
					{
						ValidateMountPoint (*options.MountPoint);
						throw_sys_sub_if (chown (mountPoint.c_str(), GetRealUserId(), GetRealGroupId()) == -1, mountPoint);
					} catch (...) { }
				}
			}
#endif

#ifdef VC_MACOSX_FUSET
			shared_ptr <VolumeInfo> mountedVolume = GetMountedVolume (*options.Path);
			if (mountedVolume)
			{
				if (mountedVolume->SerialInstanceNumber != fuseServiceSerialInstanceNumber)
					throw ParameterIncorrect (SRC_POS);
				if (!mountedVirtualDevice.IsEmpty())
				{
					if (mountedVolume->VirtualDevice.IsEmpty())
						mountedVolume->VirtualDevice = mountedVirtualDevice;

					if (!options.NoFilesystem && mountedVolume->MountPoint.IsEmpty())
					{
						for (int mountPointRetries = 20; mountPointRetries > 0; --mountPointRetries)
						{
							try
							{
								mountedVolume->MountPoint = GetDeviceMountPoint (mountedVirtualDevice);
								if (!mountedVolume->MountPoint.IsEmpty())
									break;
							}
							catch (...) { }

							Thread::Sleep (500);
						}
					}
				}
			}
			else if (!mountedVirtualDevice.IsEmpty())
			{
				mountedVolume.reset (new VolumeInfo);
				mountedVolume->Set (*volume);
				mountedVolume->ProgramVersion = VERSION_NUM;
				mountedVolume->SlotNumber = options.SlotNumber;
				mountedVolume->AuxMountPoint = fuseMountPoint;
				mountedVolume->VirtualDevice = mountedVirtualDevice;

				mountedVolume->SerialInstanceNumber = fuseServiceSerialInstanceNumber;

				if (!options.NoFilesystem)
				{
					for (int mountPointRetries = 20; mountPointRetries > 0; --mountPointRetries)
					{
						try
						{
							mountedVolume->MountPoint = GetDeviceMountPoint (mountedVirtualDevice);
							if (!mountedVolume->MountPoint.IsEmpty())
								break;
						}
						catch (...) { }

						Thread::Sleep (500);
					}
				}
			}
#else
			shared_ptr <VolumeInfo> mountedVolume = GetMountedVolume (*options.Path);
#endif
			if (!mountedVolume)
				throw ParameterIncorrect (SRC_POS);

#ifdef TC_LINUX
			mountedVolume->RequesterBacked = volume->GetFile()->IsRequesterBacked();
#endif

			VolumeEventArgs eventArgs (mountedVolume);
			VolumeMountedEvent.Raise (eventArgs);

			return mountedVolume;
		}
		catch (...)
		{
#ifdef VC_MACOSX_FUSET
			// Enumeration may itself have failed. Cleanup belongs to the instance
			// we just started, not a later volume discovered by path or slot.
			try { throw; }
			catch (exception &e) { SystemLog::WriteException (e); }
			catch (...) { }
			try
			{
				shared_ptr <VolumeInfo> cleanupVolume (new VolumeInfo);
				cleanupVolume->Set (*volume);
				cleanupVolume->ProgramVersion = VERSION_NUM;
				cleanupVolume->SlotNumber = options.SlotNumber;
				cleanupVolume->SerialInstanceNumber = fuseServiceSerialInstanceNumber;
				cleanupVolume->AuxMountPoint = fuseMountPoint;
				DismountVolume (cleanupVolume);
			}
			catch (DismountServiceCleanupFailed &) { throw; }
			catch (exception &e)
			{
				SystemLog::WriteException (e);
				throw MountServiceCleanupFailed (SRC_POS, StringConverter::ToWide (fuseMountPoint) + L"\n" + StringConverter::ToExceptionString (e));
			}
			catch (...)
			{
				throw MountServiceCleanupFailed (SRC_POS, StringConverter::ToWide (fuseMountPoint));
			}
#else
			try
			{
				shared_ptr <VolumeInfo> mountedVolume = GetMountedVolume (*options.Path);
				if (mountedVolume)
					DismountVolume (mountedVolume);
			}
			catch (...) { }
#endif
			throw;
		}
	}

	DevicePath CoreUnix::MountAuxVolumeImage (const DirectoryPath &auxMountPoint, const MountOptions &options) const
	{
		DevicePath loopDev = AttachFileToLoopDevice (string (auxMountPoint) + FuseService::GetVolumeImagePath(), options.Protection == VolumeProtection::ReadOnly);

		try
		{
			FuseService::SendAuxDeviceInfo (auxMountPoint, loopDev, loopDev);
		}
		catch (...)
		{
			try
			{
				DetachLoopDevice (loopDev);
			}
			catch (...) { }
			throw;
		}

		if (!options.NoFilesystem && options.MountPoint && !options.MountPoint->IsEmpty())
		{
			wstring filesystemType = options.FilesystemType;
			bool internalMountOnly = false;

#ifdef TC_LINUX
			bool allowFilesystemTypeFallback = filesystemType.empty();

			ResolveKernelMountOptions (loopDev, options.MountNtfsWithKernelDriver, options.MountExfatWithKernelDriver, filesystemType, internalMountOnly);
			allowFilesystemTypeFallback = allowFilesystemTypeFallback && filesystemType.empty() && !internalMountOnly;

			MountFilesystemWithFallback (loopDev, *options.MountPoint,
				StringConverter::ToSingle (filesystemType),
				allowFilesystemTypeFallback,
				options.Protection == VolumeProtection::ReadOnly,
				StringConverter::ToSingle (options.FilesystemOptions),
				internalMountOnly);
#else
			MountFilesystem (loopDev, *options.MountPoint,
				StringConverter::ToSingle (filesystemType),
				options.Protection == VolumeProtection::ReadOnly,
				StringConverter::ToSingle (options.FilesystemOptions),
				internalMountOnly);
#endif
		}

		return loopDev;
	}

	void CoreUnix::SetFileOwner (const FilesystemPath &path, const UserId &owner) const
	{
		throw_sys_if (chown (string (path).c_str(), owner.SystemId, (gid_t) -1) == -1);
	}

	DirectoryPath CoreUnix::SlotNumberToMountPoint (VolumeSlotNumber slotNumber) const
	{
		if (slotNumber < GetFirstSlotNumber() || slotNumber > GetLastSlotNumber())
			throw ParameterIncorrect (SRC_POS);

		stringstream s;
		s << GetDefaultMountPointPrefix() << slotNumber;
		return s.str();
	}

	bool CoreUnix::IsProtectedSystemDirectory (const DirectoryPath &directory) const
	{
		static const char* systemDirs[] = {
			"/usr",
			"/bin",
			"/sbin",
			"/lib",
#ifdef TC_LINUX
			"/lib32",
			"/lib64",
			"/libx32",
#endif
			"/etc",
			"/boot",
			"/root",
			"/proc",
			"/sys",
			"/dev",
			NULL
		};

		const string path = ResolveMountPoint (directory);

		// Reject the root directory.
		if (path == "/")
			return true;

		// Check if resolved path matches any system directory
		for (int i = 0; systemDirs[i] != NULL; ++i)
		{
			if (path == systemDirs[i] || path.find(string(systemDirs[i]) + "/") == 0)
				return true;
		}

		return false;
	}

	bool CoreUnix::IsDirectoryOnUserPath(const DirectoryPath &directory) const
	{
		// Obtain the PATH environment variable
		const char* pathEnv = UserEnvPATH.c_str();
		if (!pathEnv[0])
			return false;

		const string dirPath = ResolveMountPoint (directory);

		// Split PATH and compare each entry
		stringstream ss(pathEnv);
		string token;
		while (getline(ss, token, ':'))
		{
			// remove any trailing slashes from the token
			while (!token.empty() && token[token.length() - 1] == '/')
				token.erase(token.length() - 1);

			if (token.empty())
				continue;

			// check if the directory is the same as the entry or a subdirectory
			if (dirPath == token || dirPath.find(token + "/") == 0)
				return true;

			// A PATH entry may also name a missing directory under a symlink.
			try
			{
				const string entryPath = ResolveMountPoint (token);
				if (dirPath == entryPath || dirPath.find(entryPath + "/") == 0)
					return true;
			}
			catch (Exception &) { }
		}

		return false;
	}
}
