Name:           lockfast
Version:        3.0.0
Release:        1%{?dist}
Summary:        Pure-C11 offline password & passkey backup vault with Bitwarden and Proton Pass support

License:        MIT
URL:            https://github.com/nyre-vellin/lockfast
Source0:        %{url}/archive/refs/tags/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig(libsodium)
BuildRequires:  pkgconfig(sqlite3)
BuildRequires:  systemd-rpm-macros

%description
lockfast is a hardened, offline password and passkey manager written in C11 and
backed by SQLite and libsodium. It includes the CLI frontend (lockfast), a raw
ANSI/VT100 terminal UI (lockfast-tui), and an optional Unix-domain-socket key
caching daemon (lockfast-agent), with native Bitwarden/Vaultwarden encrypted JSON,
Proton Pass PGP/ZIP/JSON, TOTP 2FA, WebAuthn passkey, and Shamir emergency
recovery support.

%prep
%autosetup -n %{name}-%{version}

%build
%make_build STATIC=0 NATIVE=0 VERSION="v%{version}" EXTRA_CFLAGS="%{build_cflags}" EXTRA_LDFLAGS="%{build_ldflags}" all tui agent

%install
make DESTDIR=%{buildroot} PREFIX=%{_prefix} install install-tui install-agent
install -D -m 0644 contrib/lockfast-agent.service %{buildroot}%{_userunitdir}/lockfast-agent.service
sed -i 's|^ExecStart=[^ ]*|ExecStart=%{_bindir}/lockfast-agent|' %{buildroot}%{_userunitdir}/lockfast-agent.service
grep -q '^ExecStart=%{_bindir}/lockfast-agent ' %{buildroot}%{_userunitdir}/lockfast-agent.service

%check
./lockfast --version
./lockfast-tui --version
./lockfast-agent --version
./lockfast --no-agent --no-sandbox gen 24 --reveal

%post
%systemd_user_post lockfast-agent.service

%preun
%systemd_user_preun lockfast-agent.service

%files
%license LICENSE
%doc README.md
%{_bindir}/lockfast
%{_bindir}/lockfast-tui
%{_bindir}/lockfast-agent
%{_userunitdir}/lockfast-agent.service

%changelog
* Thu Dec 10 2026 nyre-vellin <nyre-vellin@users.noreply.github.com> - 3.0.0-1
- Rebrand project from cpass to lockfast

* Thu Dec 10 2026 nyre-vellin <nyre-vellin@users.noreply.github.com> - 2.7.1-1
- Initial Fedora RPM package for lockfast, lockfast-tui, and lockfast-agent
