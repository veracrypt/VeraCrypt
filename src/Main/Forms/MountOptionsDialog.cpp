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

#include "System.h"
#include "Main/Main.h"
#include "Main/GraphicUserInterface.h"
#include "MountOptionsDialog.h"
#ifdef __WXGTK__
#include <dlfcn.h>
#include <wx/display.h>
#endif
#ifdef TC_MACOSX
#include "Main/MacOSXWindowTitle.h"
#else
#include <wx/settings.h>
#endif

namespace VeraCrypt
{
	namespace
	{
		// Formats password dialog titles and checks whether they fit the title bar.
		class MountOptionsTitleFormatter
		{
		public:
			MountOptionsTitleFormatter (wxTopLevelWindow *window, const wxString &prefix)
				: Window (window), Prefix (prefix)
#ifndef TC_MACOSX
				, TitleFont (wxSystemSettings::GetFont (wxSYS_DEFAULT_GUI_FONT).Bold())
				// Window-manager decorations and fonts are not exposed by wxGTK. Reserve
				// space for the caption buttons and margins on both sides of the title.
				, TitleWidth (max (1, window->GetClientSize().GetWidth() - 6 * window->GetCharHeight()))
#endif
			{
			}

			wxString Format (const wxString &path) const
			{
				return Prefix + StringFormatter (LangString["ENTER_PASSWORD_FOR"], path);
			}

			bool Fits (const wxString &path) const
			{
				const wxString title = Format (path);
#ifdef TC_MACOSX
				return MacOSXWindowTitleFits (Window, title);
#else
				int width;
				Window->GetTextExtent (title, &width, NULL, NULL, NULL, &TitleFont);
				return width <= TitleWidth;
#endif
			}

		private:
			wxTopLevelWindow *Window;
			wxString Prefix;
#ifndef TC_MACOSX
			wxFont TitleFont;
			int TitleWidth;
#endif
		};
	}

#ifdef TC_MACOSX

	bool MountOptionsDialog::ProcessEvent(wxEvent& event)
	{
		if(GraphicUserInterface::HandlePasswordEntryCustomEvent (event))
			return true;
		else
			return MountOptionsDialogBase::ProcessEvent(event);
	}
#endif

	MountOptionsDialog::MountOptionsDialog (wxWindow *parent, MountOptions &options, const wxString &title, bool disableMountOptions)
		: MountOptionsDialogBase (parent, wxID_ANY, wxString()
#ifdef __WXGTK__ // GTK apparently needs wxRESIZE_BORDER to support dynamic resizing
		, wxDefaultPosition, wxSize (-1,-1), wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER
#endif
		), Options (options), ProtectionRecovery (false),
		TitlePath (title.empty() && options.Path ? wstring (*options.Path) : wstring())
#ifdef TC_UNIX
		, m_showRedBorder(false)
#endif
#ifdef __WXGTK__
		, OptionsViewport (NULL)
#endif
	{
		if (!title.empty())
			this->SetTitle (title);
		else if (!TitlePath.empty())
			this->SetTitle (StringFormatter (LangString["ENTER_PASSWORD_FOR"], TitlePath));
		else
			this->SetTitle (LangString["ENTER_TC_VOL_PASSWORD"]);

#ifdef TC_UNIX
		if (Gui->InsecureMountAllowed())
		{
			this->SetTitle (LangString["INSECURE_MODE"] + L" - " + this->GetTitle());
			m_showRedBorder = true;
			Bind(wxEVT_PAINT, &MountOptionsDialog::OnPaint, this);  
		}
#endif

		if (disableMountOptions)
			OptionsButton->Show (false);
			

#ifdef TC_MACOSX
		GraphicUserInterface::InstallPasswordEntryCustomKeyboardShortcuts (this);
#endif

		PasswordPanel = new VolumePasswordPanel (this, &options, options.Password, options.Keyfiles, !disableMountOptions, true, true, false, true, true);
		PasswordPanel->SetCacheCheckBoxValidator (wxGenericValidator (&Options.CachePassword));

		PasswordSizer->Add (PasswordPanel, 1, wxALL | wxEXPAND);

#ifdef __WXGTK__
		FilesystemOptionsSizer->Remove (FilesystemSpacer);
		OptionsPanel->Show (false);
		Fit();
		Layout();
		SetMinSize (GetSize());

		// Leave the upper panel and the dialog buttons outside the scrolling area.
		wxSizer *optionsRow = OptionsPanel->GetContainingSizer();
		OptionsViewport = new wxScrolledWindow (this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxVSCROLL | wxTAB_TRAVERSAL);
		OptionsViewport->SetScrollRate (0, GetCharHeight());

		// GTK 3 overlay scroll bars are only drawn while the pointer moves or the view
		// scrolls, so nothing would show that the options scroll. Use a permanent scroll
		// bar for this window. The call exists from GTK 3.16 on, so look it up at run time.
		typedef void (*SetOverlayScrollingFunction) (void *scrolledWindow, int overlayScrolling);
		SetOverlayScrollingFunction setOverlayScrolling = (SetOverlayScrollingFunction) dlsym (RTLD_DEFAULT, "gtk_scrolled_window_set_overlay_scrolling");
		if (setOverlayScrolling)
			setOverlayScrolling (OptionsViewport->GetHandle(), 0);

		optionsRow->Replace (OptionsPanel, OptionsViewport);
		MainSizer->GetItem (optionsRow, true)->SetProportion (1);
		OptionsPanel->Reparent (OptionsViewport);
		wxBoxSizer *contents = new wxBoxSizer (wxVERTICAL);
		contents->Add (OptionsPanel, 0, wxEXPAND);
		OptionsViewport->SetSizer (contents);
		OptionsViewport->Hide();
		OptionsPanel->Bind (wxEVT_CHILD_FOCUS, &MountOptionsDialog::OnOptionsFocus, this);
#endif

		NoFilesystemCheckBox->SetValidator (wxGenericValidator (&Options.NoFilesystem));
		RemovableCheckBox->SetValidator (wxGenericValidator (&Options.Removable));
		PartitionInSystemEncryptionScopeCheckBox->SetValidator (wxGenericValidator (&Options.PartitionInSystemEncryptionScope));
		BackupHeaderCheckBox->SetValidator (wxGenericValidator (&Options.UseBackupHeaders));

		TransferDataToWindow();

		if (Options.MountPoint && !Options.MountPoint->IsEmpty())
			 MountPointTextCtrl->SetValue (wstring (*Options.MountPoint));

		FilesystemOptionsTextCtrl->SetValue (Options.FilesystemOptions);

		ReadOnlyCheckBox->SetValue (Options.Protection == VolumeProtection::ReadOnly);
		ProtectionCheckBox->SetValue (Options.Protection == VolumeProtection::HiddenVolumeReadOnly);

		OptionsButtonLabel = OptionsButton->GetLabel();
		OptionsButton->SetLabel (OptionsButtonLabel + L" >");
		OptionsPanel->Show (false);

		MountOptions protectionOptions;
		protectionOptions.Pim = options.ProtectionPim;
		protectionOptions.Kdf = options.ProtectionKdf;
		ProtectionPasswordPanel = new VolumePasswordPanel (ProtectionSizer->GetStaticBox(), &protectionOptions, options.ProtectionPassword, options.ProtectionKeyfiles, false, true, true, false, true, true, LangString["IDT_HIDDEN_PROT_PASSWD"]);
		ProtectionPasswordPanel->TopOwnerParent = this;
		ProtectionPasswordSizer->Add (ProtectionPasswordPanel, 1, wxALL | wxEXPAND);

		Bind (wxEVT_SIZE, &MountOptionsDialog::OnSize, this);
		UpdateDialog();
		Center();
	}

	void MountOptionsDialog::OnInitDialog (wxInitDialogEvent& event)
	{
		UpdateTitle();
		if (ProtectionRecovery)
			ProtectionPasswordPanel->SetFocusToPasswordTextCtrl();
		else
			PasswordPanel->SetFocusToPasswordTextCtrl();
	}

	void MountOptionsDialog::SetProtectionRecovery (bool recovery)
	{
		if (recovery && !ProtectionRecovery)
			PasswordPanel->SetPasswordVisible (false);
		ProtectionRecovery = recovery;
		PasswordPanel->Enable (!recovery);
		if (recovery)
		{
			BackupHeaderCheckBox->SetValue (Options.UseBackupHeaders);
			OptionsPanel->Show (true);
			OptionsButton->SetLabel (OptionsButtonLabel + L" <");
			UpdateDialog();
		}
	}

	void MountOptionsDialog::OnMountPointButtonClick (wxCommandEvent& event)
	{
		DirectoryPath dir = Gui->SelectDirectory (this, wxEmptyString, false);
		if (!dir.IsEmpty())
			MountPointTextCtrl->SetValue (wstring (dir));
	}

	void MountOptionsDialog::OnOKButtonClick (wxCommandEvent& event)
	{
		/* verify that PIM values are valid before continuing*/
		int Pim = ProtectionRecovery ? Options.Pim : PasswordPanel->GetVolumePim();
		int ProtectionPim = (!ReadOnlyCheckBox->IsChecked() && ProtectionCheckBox->IsChecked())?
			ProtectionPasswordPanel->GetVolumePim() : 0;

		/* invalid PIM: set focus to PIM field and stop processing */
		if (!ProtectionRecovery && (-1 == Pim || (PartitionInSystemEncryptionScopeCheckBox->IsChecked() && Pim > MAX_BOOT_PIM_VALUE)))
		{
			PasswordPanel->SetFocusToPimTextCtrl();
			return;
		}

		if (-1 == ProtectionPim || (PartitionInSystemEncryptionScopeCheckBox->IsChecked() && ProtectionPim > MAX_BOOT_PIM_VALUE))
		{
			ProtectionPasswordPanel->SetFocusToPimTextCtrl();
			return;
		}

		TransferDataFromWindow();

		if (!ProtectionRecovery)
		{
			try
			{
				Options.Password = PasswordPanel->GetPassword(Options.PartitionInSystemEncryptionScope);
			}
			catch (PasswordException& e)
			{
				Gui->ShowWarning (e);
				return;
			}

			if (Options.PartitionInSystemEncryptionScope && Options.Password->Size() > VolumePassword::MaxLegacySize)
			{
				Gui->ShowWarning (StringFormatter (LangString["LINUX_SYSTEM_ENC_PW_LENGTH_NOTE"], (int) VolumePassword::MaxLegacySize));
				return;
			}

			Options.Pim = Pim;
			Options.Kdf = PasswordPanel->GetPkcs5Kdf();
			Options.Keyfiles = PasswordPanel->GetKeyfiles();
		}

		if (ReadOnlyCheckBox->IsChecked())
		{
			Options.Protection = VolumeProtection::ReadOnly;
		}
		else if (ProtectionCheckBox->IsChecked())
		{
			try
			{
				Options.ProtectionPassword = ProtectionPasswordPanel->GetPassword(false);
			}
			catch (PasswordException& e)
			{
				Gui->ShowWarning (e);
				return;
			}
			Options.Protection = VolumeProtection::HiddenVolumeReadOnly;
			Options.ProtectionPim = ProtectionPim;
			Options.ProtectionKdf = ProtectionPasswordPanel->GetPkcs5Kdf();
			Options.ProtectionKeyfiles = ProtectionPasswordPanel->GetKeyfiles();
		}
		else
		{
			Options.Protection = VolumeProtection::None;
		}

		wstring mountPoint (MountPointTextCtrl->GetValue());
		if (!mountPoint.empty())
			Options.MountPoint = make_shared <DirectoryPath> (mountPoint);

		Options.FilesystemOptions = FilesystemOptionsTextCtrl->GetValue();
		Options.EMVSupportEnabled = Gui->GetPreferences().EMVSupportEnabled;

		EndModal (wxID_OK);
	}

	void MountOptionsDialog::OnOptionsButtonClick (wxCommandEvent& event)
	{
		FreezeScope freeze (this);
		OptionsPanel->Show (!OptionsPanel->IsShown());
		UpdateDialog();
		OptionsButton->SetLabel (OptionsButtonLabel + (OptionsPanel->IsShown() ? L" <" : L" >"));
	}

	void MountOptionsDialog::OnProtectionCheckBoxClick (wxCommandEvent& event)
	{
		FreezeScope freeze (this);
		ProtectionPasswordPanel->Show (event.IsChecked());
#ifdef __WXGTK__
		FitOptions();
		if (event.IsChecked())
			ProtectionPasswordPanel->SetFocusToPasswordTextCtrl();
#else
		Fit();
		Layout();
		ProtectionPasswordPanel->SetFocusToPasswordTextCtrl();
#endif
	}

	void MountOptionsDialog::OnProtectionHyperlinkClick (wxHyperlinkEvent& event)
	{
		Gui->OpenHomepageLink (this, L"hiddenvolprotection");
	}

	void MountOptionsDialog::UpdateDialog ()
	{
		FreezeScope freeze (this);

#ifdef TC_WINDOWS
		FilesystemSizer->Show (false);
#else
		FilesystemOptionsSizer->Show (!NoFilesystemCheckBox->IsChecked());

#	ifdef TC_MACOSX
		FilesystemOptionsStaticText->Show (false);
		FilesystemOptionsTextCtrl->Show (false);
#	endif

		if (!Options.Path || Options.Path->IsEmpty())
		{
			MountPointTextCtrlStaticText->Show (false);
			MountPointTextCtrl->Show (false);
			MountPointButton->Show (false);
		}
		RemovableCheckBox->Show (false);
#endif
		ProtectionSizer->Show (!ReadOnlyCheckBox->IsChecked());
		ProtectionPasswordPanel->Show (!ReadOnlyCheckBox->IsChecked() && ProtectionCheckBox->IsChecked());

#ifdef __WXGTK__
		FitOptions();
#else
		Fit();
		Layout();
		MainSizer->Fit( this );
#endif
		UpdateTitle();
	}

#ifdef __WXGTK__
	void MountOptionsDialog::Fit ()
	{
		// The password panels call Fit() on this dialog when their contents
		// change size, for example after "Use PIM" is checked.
		if (OptionsViewport)
			FitOptions();
		else
			MountOptionsDialogBase::Fit();
	}

	void MountOptionsDialog::OnOptionsFocus (wxChildFocusEvent& event)
	{
		event.Skip();
		CallAfter (&MountOptionsDialog::ShowFocusedOption);
	}

	void MountOptionsDialog::ShowFocusedOption ()
	{
		// The scroller's only direct child is the full panel. Follow the actual
		// focused control, including those inside nested panels and static boxes.
		wxWindow *control = wxWindow::FindFocus();
		if (!control || !OptionsPanel->IsShown() || !OptionsPanel->IsDescendant (control))
			return;

		int x, y, dx, dy;
		OptionsViewport->GetViewStart (&x, &y);
		OptionsViewport->GetScrollPixelsPerUnit (&dx, &dy);
		if (dy <= 0)
			return;
		int top = OptionsViewport->ScreenToClient (control->GetScreenPosition()).y;
		int below = top + control->GetSize().y - OptionsViewport->GetClientSize().y;
		if (top < 0)
			OptionsViewport->Scroll (x, y - (dy - 1 - top) / dy);
		else if (below > 0)
			OptionsViewport->Scroll (x, y + (below + dy - 1) / dy);
	}

	void MountOptionsDialog::FitOptions ()
	{
		if (OptionsPanel->IsShown() && !OptionsViewport->IsShown())
		{
			OptionsViewport->Show();
			// wxGTK builds the native focus chain from the windows that can take the
			// focus at that time, so the hidden scroller was left out of it. Moving the
			// scroller in the tab order rebuilds the chain and keeps the options right
			// after the Options button, where the panel was before.
			OptionsViewport->MoveAfterInTabOrder (OptionsButton);
		}
		else
			OptionsViewport->Show (OptionsPanel->IsShown());

		if (!OptionsPanel->IsShown())
		{
			OptionsViewport->Scroll (0, 0);
			MountOptionsDialogBase::Fit();
			Layout();
			return;
		}

		// Let the options take spare height without making their full height a minimum.
		OptionsPanel->InvalidateBestSize();
		wxSize content = OptionsSizer->GetMinSize();
		OptionsPanel->SetMinSize (content);
		const int minimum = GetCharHeight() * 3;
		OptionsViewport->SetMinSize (wxSize (content.x, minimum));
		wxSize size = ClientToWindowSize (MainSizer->GetMinSize());
		size.y += content.y - minimum;

		int display = wxDisplay::GetFromWindow (this);
		wxRect area = wxDisplay (display == wxNOT_FOUND ? 0 : display).GetClientArea();
		if (size.y > area.height)
		{
			// The options scroll: give the scroll bar its own room beside them.
			const int bar = wxSystemSettings::GetMetric (wxSYS_VSCROLL_X, this);
			OptionsViewport->SetMinSize (wxSize (content.x + (bar > 0 ? bar : 0), minimum));
			size.x = ClientToWindowSize (MainSizer->GetMinSize()).x;
			size.y = area.height;
		}
		SetSize (size);
		Layout();
		OptionsViewport->FitInside();
		if (IsShown())
		{
			wxPoint position = GetPosition();
			if (position.y + GetSize().y > area.GetBottom() + 1)
				position.y = area.GetBottom() + 1 - GetSize().y;
			if (position.y < area.y)
				position.y = area.y;
			Move (position);
		}
	}
#endif

	void MountOptionsDialog::UpdateTitle ()
	{
		if (TitlePath.empty())
			return;

		wxString titlePrefix;
#ifdef TC_UNIX
		if (m_showRedBorder)
			titlePrefix = LangString["INSECURE_MODE"] + L" - ";
#endif
		const MountOptionsTitleFormatter titleFormatter (this, titlePrefix);

#ifdef TC_MACOSX
		// AppKit needs the full title to lay out the available caption width.
		const wxString fullTitle = titleFormatter.Format (TitlePath);
		if (GetTitle() != fullTitle)
			SetTitle (fullTitle);
#endif

		wxString displayPath = TitlePath;
		if (!titleFormatter.Fits (TitlePath))
		{
			const wxString baseName = wstring (FilesystemPath (wstring (TitlePath)).ToBaseName());
			displayPath = baseName;
			const wxString suffix = L"\u2026/" + baseName;
			if (TitlePath != baseName && titleFormatter.Fits (suffix))
			{
				// Preserve the complete basename, then spend the remaining width on
				// the beginning of the path. Measure the whole localized title.
				size_t low = 0, high = TitlePath.length() - baseName.length();
				while (low < high)
				{
					size_t middle = low + (high - low + 1) / 2;
					if (titleFormatter.Fits (TitlePath.Left (middle) + suffix))
						low = middle;
					else
						high = middle - 1;
				}
				displayPath = TitlePath.Left (low) + suffix;
			}
			else if (!titleFormatter.Fits (baseName))
			{
				// If even the basename is too wide, retain its beginning and end
				// rather than letting the window manager truncate the extension.
				size_t low = 0, high = baseName.length();
				while (low < high)
				{
					size_t middle = low + (high - low + 1) / 2;
					if (titleFormatter.Fits (baseName.Left ((middle + 1) / 2) + L"\u2026" + baseName.Right (middle / 2)))
						low = middle;
					else
						high = middle - 1;
				}
				displayPath = baseName.Left ((low + 1) / 2) + L"\u2026" + baseName.Right (low / 2);
			}
		}

		const wxString title = titleFormatter.Format (displayPath);
		if (GetTitle() != title)
			SetTitle (title);
	}

#ifdef TC_UNIX
	void MountOptionsDialog::OnPaint(wxPaintEvent& event)  
	{  
		wxPaintDC dc(this);  
		if (m_showRedBorder)  
		{  
			wxSize size = GetClientSize();  
			wxPen pen(*wxRED, 3); // 3 pixels width  
			dc.SetPen(pen);  
			dc.SetBrush(*wxTRANSPARENT_BRUSH);  
			dc.DrawRectangle(0, 0, size.GetWidth(), size.GetHeight());  
		}  
		event.Skip();  
	}  
	
#endif

	void MountOptionsDialog::OnSize(wxSizeEvent& event)
	{  
		UpdateTitle();
		event.Skip();  
#ifdef TC_UNIX
		if (m_showRedBorder)  
			Refresh();  
#endif
	}
}
