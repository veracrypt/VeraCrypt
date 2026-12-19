/* Copyright (c) 2026 AM Crypto. Licensed under the Apache License 2.0. */
#include "Common/SystemEncryptionSetup.h"
#include <stdio.h>

using namespace VeraCrypt;

static std::wstring Root;
static int Checks;

static void Require (bool condition, const char *test, const char *message, DWORD error = ERROR_SUCCESS)
{
	++Checks;
	if (!condition)
	{
		fprintf (stderr, "FAIL: %s: %s (error %lu)\n", test, message, error);
		ExitProcess (1);
	}
}

static SystemEncryptionSetup::Registration TestRegistration ()
{
	SystemEncryptionSetup::Registration registration;
	registration.Directory = Root + L"\\WSUS";
	registration.Drivers = L"C:\\Program Files\\VeraCrypt";
	registration.Script = L"C:\\Program Files\\Common Files\\VeraCryptSystem\\SetupComplete.cmd";
	registration.OwnedDrivers.push_back (registration.Drivers);
	registration.OwnedScripts.push_back (registration.Script);
	registration.OwnedScripts.push_back (L"C:\\ProgramData\\VeraCrypt\\SetupComplete.cmd");
	return registration;
}

static std::wstring File () { return SystemEncryptionSetup::ConfigPath (TestRegistration ()); }

static bool Exists () { return GetFileAttributesW (File ().c_str ()) != INVALID_FILE_ATTRIBUTES; }

static void Write (const std::string &content)
{
	CreateDirectoryW (TestRegistration ().Directory.c_str (), NULL);
	SystemEncryptionFiles::Handle file (CreateFileW (File ().c_str (), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL));
	Require (file.Value != INVALID_HANDLE_VALUE, "fixture", "create", GetLastError ());
	DWORD written = 0;
	Require (content.empty () || (WriteFile (file.Value, content.data (), (DWORD) content.size (), &written, NULL)
		&& written == content.size ()), "fixture", "write", GetLastError ());
}

static std::string Contents ()
{
	std::vector<unsigned char> data;
	DWORD error = SystemEncryptionFiles::ReadWhole (File (), data, 1024 * 1024);
	Require (error == ERROR_SUCCESS, "fixture", "read", error);
	return std::string (data.begin (), data.end ());
}

static std::string Utf16 (const std::string &ascii)
{
	std::string text ("\xff\xfe", 2);
	for (size_t i = 0; i < ascii.size (); ++i)
	{
		text += ascii[i];
		text += '\0';
	}
	return text;
}

static void Unregister (const char *test)
{
	DWORD error = SystemEncryptionSetup::Unregister (TestRegistration ());
	Require (error == ERROR_SUCCESS, test, "unregister", error);
}

static void Removed (const char *test, const std::string &content)
{
	Write (content);
	Unregister (test);
	Require (!Exists (), test, "the file must be removed");
}

// The file must be kept as it is
static void Untouched (const char *test, const std::string &content)
{
	Write (content);
	Unregister (test);
	Require (Exists (), test, "the file must be kept");
	Require (Contents () == content, test, "the content must not change");
}

// VeraCrypt's values must be removed, and the rest kept
static void Trimmed (const char *test, const std::string &content, const char *kept)
{
	Write (content);
	Unregister (test);
	Require (Exists (), test, "the file must be kept");
	const std::string result = Contents ();
	Require (result.find (kept) != std::string::npos, test, "the other content must be kept");
	Require (result.find ("VeraCrypt") == std::string::npos, test, "VeraCrypt's values must be removed");
}

int wmain (int argc, wchar_t **argv)
{
	Require (argc == 2, "arguments", "a test directory is required");
	Root = argv[1];
	const std::string header = "[SetupConfig]\r\n";
	const std::string drivers = "ReflectDrivers=\"C:\\Program Files\\VeraCrypt\"\r\n";
	const std::string script = "PostOOBE=C:\\ProgramData\\VeraCrypt\\SetupComplete.cmd\r\n";

	// No file, and no directory
	Unregister ("missing file");
	Require (!Exists (), "missing file", "no file must be created");

	// Issue #1483: what removing system encryption left behind
	Removed ("values of VeraCrypt 1.26.29 and older", header + drivers + script);
	Removed ("already empty section", header);
	Removed ("no line break", "[SetupConfig]");
	Removed ("blank lines and case", "\r\n \t[SETUPCONFIG] \n\n");
	Removed ("UTF-16", Utf16 (header));
	Removed ("UTF-16 with values", Utf16 (header + drivers + script));
	Removed ("UTF-8 byte order mark", "\xef\xbb\xbf" + header);

	// A full cycle, twice: the file must be usable again after its removal
	for (int i = 0; i < 2; ++i)
	{
		DWORD error = SystemEncryptionSetup::Register (TestRegistration ());
		Require (error == ERROR_SUCCESS, "cycle", "register", error);
		std::wstring value;
		error = SystemEncryptionSetup::GetValue (File (), L"ReflectDrivers", value);
		Require (error == ERROR_SUCCESS && value == TestRegistration ().Drivers, "cycle", "registered value", error);
		Unregister ("cycle");
		Require (!Exists (), "cycle", "the file must be removed");
	}

	// Never remove what somebody else configured
	Trimmed ("other key", header + drivers + script + "Priority=Normal\r\n", "Priority=Normal");
	Trimmed ("other section", header + drivers + script + "[Other]\r\n", "[Other]");
	Trimmed ("comment", header + "; note\r\n" + drivers + script, "; note");
	Untouched ("foreign values", header + "ReflectDrivers=C:\\Other\r\nPostOOBE=C:\\Other\\SetupComplete.cmd\r\n");
	Untouched ("other section only", "[Other]\r\n");
	Untouched ("key without a value", header + "Priority=\r\n");
	Untouched ("no section", "\r\n");
	Untouched ("no content", "");
	Untouched ("not a section", "[SetupConfig]x\r\n");
	Untouched ("truncated UTF-16", Utf16 (header) + "x");
	Untouched ("large file", header + std::string (64 * 1024, ' ') + "\r\n");

	// An installed program that is using the file must not lose it
	{
		Write (header);
		SystemEncryptionFiles::Handle file (CreateFileW (File ().c_str (), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL));
		Require (file.Value != INVALID_HANDLE_VALUE, "file in use", "open", GetLastError ());
		DWORD error = SystemEncryptionSetup::Unregister (TestRegistration ());
		Require (error == ERROR_SHARING_VIOLATION, "file in use", "the failure must be reported", error);
		Require (Exists (), "file in use", "the file must be kept");
	}
	Removed ("retry", header);

	// UpdateSetupConfigFile reads ReflectDrivers again while a reader may still be open.
	{
		Write (header + drivers + script);
		SystemEncryptionFiles::Handle reader (CreateFileW (File ().c_str (), GENERIC_READ,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL));
		Require (reader.Value != INVALID_HANDLE_VALUE, "shared reader", "open", GetLastError ());
		DWORD flags = 0;
		BOOL ok = GetVolumeInformationByHandleW (reader.Value, NULL, 0, NULL, NULL, &flags, NULL, 0);
		Require (ok != FALSE, "shared reader", "volume flags", GetLastError ());
		Unregister ("shared reader");
		if (flags & FILE_SUPPORTS_POSIX_UNLINK_RENAME)
		{
			std::wstring value;
			DWORD error = SystemEncryptionSetup::GetValue (File (), L"ReflectDrivers", value);
			Require (error == ERROR_SUCCESS && value.empty (), "shared reader", "verify removal", error);
		}
	}
	Require (!Exists (), "shared reader", "the file must be removed");

	// A file that must be kept is no failure, even if it is in use
	{
		Write (header + "Priority=Normal\r\n");
		SystemEncryptionFiles::Handle file (CreateFileW (File ().c_str (), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL));
		Require (file.Value != INVALID_HANDLE_VALUE, "kept file in use", "open", GetLastError ());
		Unregister ("kept file in use");
		Require (Exists (), "kept file in use", "the file must be kept");
	}

	printf ("PASS: %d checks\n", Checks);
	return 0;
}
