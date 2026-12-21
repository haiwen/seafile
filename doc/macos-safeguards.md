# Apple Silicon development build

Use matching `dev/client-safeguards` branches of the engine and desktop client.
These steps produce local test executables, not a signed, relocatable application.
They assume Apple Silicon Homebrew, Xcode command line tools, pkg-config, CMake,
Autoconf, Automake, GNU libtool, Vala, GLib, Jansson, libevent, OpenSSL 3,
Argon2 and Qt 6 with Core5Compat and LinguistTools. The macOS SDK supplies
SQLite, curl and zlib. Use a fresh directory without spaces containing the
two checkouts as `seafile` and `seafile-client`. Run in Bash.

```sh
set -e
export PREFIX="$PWD/prefix"
mkdir -p "$PREFIX"
export PATH="$PREFIX/bin:/opt/homebrew/opt/libtool/libexec/gnubin:$PATH"
export CPPFLAGS="-I$PREFIX/include -I/opt/homebrew/include -I/opt/homebrew/opt/openssl@3/include"
export LDFLAGS="-L$PREFIX/lib -L/opt/homebrew/lib -L/opt/homebrew/opt/openssl@3/lib"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig:/opt/homebrew/opt/openssl@3/lib/pkgconfig"

git clone https://github.com/haiwen/libsearpc.git rpc
(cd rpc && git checkout 3a4548697a498c951bd421248bcbdb1873f7616d &&
 autoreconf -fi && ./configure --prefix="$PREFIX" --with-python3 &&
 make -j6 && make install)

# The Homebrew websockets bottle may omit the SOCKS5 fields used by notif-mgr.
git clone --depth 1 -b v4.3.5 https://github.com/warmcat/libwebsockets.git lws
cmake -S lws -B lws-out -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DLWS_WITH_SOCKS5=ON -DLWS_WITHOUT_TESTAPPS=ON -DLWS_WITH_STATIC=OFF \
  -DDISABLE_WERROR=ON -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build lws-out -j6 --target install

# Keep generated Vala and autotools files out of the source tree.
mkdir engine
git -C seafile archive HEAD | tar xf - -C engine
(cd engine && autoreconf -fi && ./configure --prefix="$PREFIX" &&
 make -j6 && make check && make -C lib install && make -C include install)
(cd seafile && tests/logging/run.sh && python3 -B -m unittest discover -s tests/stress)

# Qt 6.7.2 with recent Apple Clang needs arm_acle.h for __yield.
cmake -G "Unix Makefiles" -S seafile-client -B ui -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DCMAKE_PREFIX_PATH="/opt/homebrew/opt/qt;$PREFIX" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS="-include arm_acle.h" -DCMAKE_INSTALL_PREFIX="$PREFIX"
# Older Qt exports AGL even when it is absent from the selected SDK.
if ! test -d "$(xcrun --show-sdk-path)/System/Library/Frameworks/AGL.framework"; then
  sed -i '' 's/-framework AGL //g' ui/CMakeFiles/seafile-applet.dir/link.txt
fi
cmake --build ui -j6
cmake -S seafile-client/tests/exclusions -B exclusions-test \
  -DCMAKE_PREFIX_PATH=/opt/homebrew/opt/qt -DCMAKE_CXX_FLAGS="-include arm_acle.h"
cmake --build exclusions-test
ctest --test-dir exclusions-test --output-on-failure
```

Keep the prefix in place. Dependencies may target a newer OS than the
client's declared minimum. Test in a disposable macOS account before running
the GUI. Launching the raw applet in a normal account can contact an existing
daemon. For daemon-only smoke tests use a temporary HOME and explicit fresh
directories for -c (including logs/), -d and -w.

## What to check

* An incremental indexing burst of 1,000 added or updated files in 30 seconds
  emits one sync.change_burst message per library with a five-minute cooldown.
  This counts index changes, not distinct paths. Initial and forced commits
  bypass the detector. It does not stop uploads.
* Ignore a folder adds a relative rule to seafile-ignore.txt. This file may sync
  across machines. Verify any previously tracked files separately on a test server.
* On POSIX, an ignored directory has one status entry. Check badges after
  changing rules on previously synced folders, particularly cached child entries.
* Each daemon log rotates at 10 MiB with four backups. Rotation is checked
  after writes, periodically for direct writers. Legacy logs are left alone.
