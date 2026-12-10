Name:           cpass
Version:        2.7.1
Release:        1%{?dist}
Summary:        Pure-C11 offline password & passkey backup vault with Bitwarden and Proton Pass support

License:        MIT
URL:            https://github.com/nyre-vellin/cpass
Source0:        %{url}/archive/refs/tags/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig(libsodium)
BuildRequires:  pkgconfig(sqlite3)
BuildRequires:  systemd-rpm-macros

%description
cpass is a hardened, offline password and passkey manager written in C11 and
backed by SQLite and libsodium. It includes the CLI frontend (cpass), a raw
ANSI/VT100 terminal UI (cpass-tui), and an optional Unix-domain-socket key
caching daemon (cpass-agent), with native Bitwarden/Vaultwarden encrypted JSON,
Proton Pass PGP/ZIP/JSON, TOTP 2FA, WebAuthn passkey, and Shamir emergency
recovery support.

%prep
%autosetup -n %{name}-%{version}

%build
%make_build STATIC=0 NATIVE=0 VERSION="v%{version}" EXTRA_CFLAGS="%{build_cflags}" EXTRA_LDFLAGS="%{build_ldflags}" all tui agent

%install
make DESTDIR=%{buildroot} PREFIX=%{_prefix} install install-tui install-agent
install -D -m 0644 contrib/cpass-agent.service %{buildroot}%{_userunitdir}/cpass-agent.service
sed -i 's|^ExecStart=[^ ]*|ExecStart=%{_bindir}/cpass-agent|' %{buildroot}%{_userunitdir}/cpass-agent.service
grep -q '^ExecStart=%{_bindir}/cpass-agent ' %{buildroot}%{_userunitdir}/cpass-agent.service

%check
./cpass --version
./cpass-tui --version
./cpass-agent --version
./cpass --no-agent --no-sandbox gen 24 --reveal

%post
%systemd_user_post cpass-agent.service

%preun
%systemd_user_preun cpass-agent.service

%files
%license LICENSE
%doc README.md
%{_bindir}/cpass
%{_bindir}/cpass-tui
%{_bindir}/cpass-agent
%{_userunitdir}/cpass-agent.service

%changelog
* Thu Dec 10 2026 nyre-vellin <nyre-vellin@users.noreply.github.com> - 2.7.1-1
- Initial Fedora RPM package for cpass, cpass-tui, and cpass-agent
