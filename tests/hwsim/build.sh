#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# usage: build.sh [-t TARGET] [sdk|rootfs|kernel|userland|initramfs|all]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(cd "$HERE/../.." && pwd)
B=$TOP/builds
JOBS=$(nproc)
only=

die() {
	echo "build.sh: $*" >&2
	exit 1
}

while getopts t: opt; do
	case $opt in
	t) only=$OPTARG ;;
	*) die "usage: build.sh [-t TARGET] [sdk|rootfs|kernel|userland|initramfs|all]" ;;
	esac
done
shift $((OPTIND - 1))
step=${1:-all}

. "$HERE/config.example"
[ ! -e "$HERE/config" ] || . "$HERE/config"
TARGETS=${only:-$TARGETS}

run() {
	local log=$1
	shift
	mkdir -p "$(dirname "$log")"
	"$@" > "$log" 2>&1 || {
		tail -n 30 "$log" >&2
		die "failed, see $log"
	}
}

src_get() {
	local dir=$B/src/$1 repo=$2 ref=$3
	local want="$repo $ref"

	if [ -d "$repo" ] && [ -n "$(git -C "$repo" status --porcelain)" ]; then
		echo "warning: $repo has uncommitted changes, they are not tested"
	fi
	mkdir -p "$dir"
	[ -d "$dir/.git" ] || git -C "$dir" init -q
	if [ "$(cat "$dir/.git/hwsim-ref" 2>/dev/null)" = "$want" ] && [ ${#ref} = 40 ]; then
		return
	fi
	if ! git -C "$dir" fetch -q --depth 1 "$repo" "$ref" 2>/dev/null; then
		git -C "$dir" fetch -q "$repo" || die "cannot fetch $repo"
		git -C "$dir" rev-parse -q --verify "$ref^{commit}" > /dev/null ||
			die "$repo has no $ref"
		git -C "$dir" update-ref FETCH_HEAD "$ref"
	fi
	git -C "$dir" checkout -q --force --detach FETCH_HEAD
	echo "$want" > "$dir/.git/hwsim-ref"
	echo "$1: $(git -C "$dir" log -1 --format='%h %s')"
}

release_get() {
	local url=$OPENWRT_URL/targets/$RELEASE_DIR pattern=$1 name

	mkdir -p "$DL"
	[ -s "$DL/sha256sums" ] || curl -sSf -o "$DL/sha256sums" "$url/sha256sums"
	name=$(sed 's/^[0-9a-f]* \*//' "$DL/sha256sums" | grep -E "^openwrt-.*$pattern\$" | head -n 1)
	[ -n "$name" ] || die "$url has no $pattern"
	[ -s "$DL/$name" ] || {
		curl -sSf -C - -o "$DL/$name.part" "$url/$name"
		mv "$DL/$name.part" "$DL/$name"
	}
	(cd "$DL" && grep -F "*$name" sha256sums | sha256sum -c --quiet -) >&2 ||
		die "wrong checksum: $DL/$name"
	echo "$DL/$name"
}

do_sdk() {
	local file

	[ ! -e "$OUT/sdk/.done" ] || return 0
	file=$(release_get "sdk-.*$SDK_FILE")
	rm -rf "$OUT/sdk"
	mkdir -p "$OUT/sdk"
	tar -C "$OUT/sdk" --zstd --strip-components=1 -xf "$file"
	mkdir -p "$OUT/sdk/staging_dir/usr/include" "$OUT/sdk/staging_dir/usr/lib"
	touch "$OUT/sdk/.done"
}

do_rootfs() {
	local file apk=$OUT/sdk/staging_dir/host/bin/apk

	[ ! -e "$OUT/rootfs/.done" ] || return 0
	file=$(release_get "$ROOTFS_FILE")
	rm -rf "$OUT/rootfs"
	mkdir -p "$OUT/rootfs"
	tar -C "$OUT/rootfs" --exclude='./dev/*' -xf "$file"
	run "$OUT/log/apk.log" "$apk" --root "$OUT/rootfs" --arch "$PKG_ARCH" \
		--keys-dir "$OUT/rootfs/etc/apk/keys" --usermode --no-scripts --no-cache \
		--repositories-file "$OUT/rootfs/etc/apk/repositories.d/distfeeds.list" \
		add ip-full ucode-mod-socket ucode-mod-fs socat bash nftables ethtool
	ln -sf ../usr/libexec/ip-full "$OUT/rootfs/sbin/ip"
	[ -x "$OUT/rootfs/sbin/ip" ] || die "the root filesystem has no ip-full"
	rm -rf "$OUT/rootfs/lib/modules" "$OUT/rootfs"/etc/modules*.d
	touch "$OUT/rootfs/.done"
}

kmake() {
	make -C "$B/src/linux" O="$OUT/linux" ARCH="$KARCH" CROSS_COMPILE="$CROSS" -j"$JOBS" "$@"
}

do_kernel() {
	local opt frag="$HERE/kernel.config"

	[ -e "$B/src/linux/drivers/net/pon/pon_hwsim.h" ] ||
		die "$LINUX_REPO $LINUX_REF has no pon_hwsim"
	[ ! -e "$HERE/targets/$TARGET.config" ] || frag="$HERE/targets/$TARGET.config $frag"
	mkdir -p "$OUT/linux"
	run "$OUT/log/kernel-config.log" kmake "$KCONFIG"
	run "$OUT/log/kernel-merge.log" env ARCH="$KARCH" CROSS_COMPILE="$CROSS" \
		"$B/src/linux/scripts/kconfig/merge_config.sh" -m -O "$OUT/linux" \
		"$OUT/linux/.config" $frag
	run "$OUT/log/kernel-oldconfig.log" kmake olddefconfig
	for opt in $(grep -hE '^CONFIG_' $frag); do
		grep -qxF "$opt" "$OUT/linux/.config" || die "the kernel lost $opt"
	done
	run "$OUT/log/kernel.log" kmake "${KIMAGE##*/}" modules
	rm -rf "$OUT/modules" "$OUT/headers"
	run "$OUT/log/kernel-modules.log" kmake INSTALL_MOD_PATH="$OUT/modules" \
		INSTALL_MOD_STRIP=1 modules_install
	run "$OUT/log/kernel-headers.log" kmake INSTALL_HDR_PATH="$OUT/headers" headers_install
	cp "$HERE/include/linux/pon_link.h" "$OUT/headers/include/linux/"
}

cm() {
	local name=$1 src=$2
	shift 2
	run "$OUT/log/$name-config.log" cmake -S "$src" -B "$OUT/obj/$name" -G Ninja \
		-DCMAKE_TOOLCHAIN_FILE="$OUT/toolchain.cmake" -DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_INSTALL_RPATH="$PREFIX/lib" \
		-DCMAKE_BUILD_WITH_INSTALL_RPATH=ON \
		-DCMAKE_POLICY_VERSION_MINIMUM=3.5 "$@"
	run "$OUT/log/$name.log" cmake --build "$OUT/obj/$name" ${CM_TARGET:+--target $CM_TARGET}
	echo "$name: built, $(grep -c 'warning:' "$OUT/log/$name.log" || true) warnings"
}

cmi() {
	cm "$@"
	run "$OUT/log/$1-install.log" env DESTDIR="$STAGE" cmake --install "$OUT/obj/$1"
}

do_userland() {
	local nl=$STAGE$PREFIX/include/libnl-tiny uapi=$OUT/headers/include
	local jsonc=$B/dl/${JSON_C_URL##*/}

	rm -rf "$STAGE" "$OUT/obj"
	mkdir -p "$STAGE$PREFIX/lib" "$STAGE$PREFIX/include" "$STAGE$PREFIX/libexec/omci" \
		"$STAGE$PREFIX/bin" "$STAGE$PREFIX/sbin"
	cat > "$OUT/toolchain.cmake" <<-EOF
		set(CMAKE_SYSTEM_NAME Linux)
		set(CMAKE_SYSTEM_PROCESSOR $CPU)
		set(CMAKE_C_COMPILER ${CROSS}gcc)
		set(CMAKE_C_FLAGS_INIT "-I$uapi -I$STAGE$PREFIX/include")
		set(CMAKE_EXE_LINKER_FLAGS_INIT "-L$STAGE$PREFIX/lib -Wl,-rpath-link,$STAGE$PREFIX/lib")
		set(CMAKE_SHARED_LINKER_FLAGS_INIT "-L$STAGE$PREFIX/lib -Wl,-rpath-link,$STAGE$PREFIX/lib")
		set(CMAKE_FIND_ROOT_PATH $STAGE$PREFIX $OUT/headers)
		set(CMAKE_PREFIX_PATH /)
		set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
		set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
		set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
		set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
	EOF

	echo "$JSON_C_SHA256  $jsonc" | sha256sum -c --quiet - || die "wrong checksum: $jsonc"
	rm -rf "$OUT/obj/json-c-src"
	mkdir -p "$OUT/obj/json-c-src"
	tar -C "$OUT/obj/json-c-src" --strip-components=1 -xf "$jsonc"
	cmi json-c "$OUT/obj/json-c-src" -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF \
		-DDISABLE_EXTRA_LIBS=ON -DBUILD_APPS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON

	cmi libubox "$B/src/libubox" -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF
	cmi libnl-tiny "$B/src/libnl-tiny"
	cmi ubus "$B/src/ubus" -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF
	cmi uci "$B/src/uci" -DBUILD_LUA=OFF
	CM_TARGET=udebug cm udebug "$B/src/udebug" -Ducode_include_dir="$STAGE$PREFIX/include"
	cp -d "$OUT"/obj/udebug/libudebug.so* "$STAGE$PREFIX/lib/"
	cp "$B/src/udebug/udebug.h" "$B/src/udebug/udebug-pcap.h" "$STAGE$PREFIX/include/"
	cmi libpon "$B/src/pon-tool/libpon" -DLIBNL_INCLUDE="$nl"
	cmi libomci-apply "$TOP/libomci-apply" -DLIBNL_INCLUDE="$nl"
	cmi libomci-backend "$TOP/libomci-backend"
	cmi omcid "$TOP/omcid" -DLIBNL_INCLUDE="$nl"
	CM_TARGET=pon cm pon-tool "$B/src/pon-tool/pon-tool" -DLIBNL_INCLUDE="$nl"
	cp "$OUT/obj/pon-tool/pon" "$STAGE$PREFIX/bin/"
	cmi pon-olt "$TOP/olt"
	CM_TARGET=olt-sim cm olt-sim "$TOP/omcid" -DOMCID_HOST=ON -DLIBNL_INCLUDE="$nl" \
		-DPON_UAPI_INCLUDE="$uapi" -DLIBPON_INCLUDE="$STAGE$PREFIX/include" \
		-DLIBPON_SOURCE="$B/src/pon-tool/libpon"
	cp "$OUT/obj/olt-sim/olt-sim" "$STAGE$PREFIX/bin/"
	install -m 0755 "$TOP"/libomci-backend/files/{swdl-verify,factory-reset,reboot-onu,onu-disabled} \
		"$STAGE$PREFIX/libexec/omci/"
}

do_initramfs() {
	local root=$OUT/initramfs

	rm -rf "$root"
	cp -a "$OUT/rootfs" "$root"
	rm -f "$root/.done"
	mkdir -p "$root$PREFIX" "$root/lib" "$root/dev" "$root/proc" "$root/sys" "$root/tmp"
	cp -a "$OUT/modules/lib/modules" "$root/lib/"
	find "$root/lib/modules" -name '*.ko' ! -path '*/pon/*' -delete
	cp -a "$STAGE$PREFIX/." "$root$PREFIX/"
	rm -rf "$root$PREFIX/include" "$root$PREFIX"/lib/*.a
	mkdir -p "$root$PREFIX/hwsim/scripts" "$root$PREFIX/hwsim/selftests"
	cp -a "$HERE/guest.sh" "$HERE/lib.sh" "$HERE/olt.uc" "$HERE/tests" "$HERE/scenarios" \
		"$root$PREFIX/hwsim/"
	cp "$TOP"/omcid/test/scripts/*.olt "$root$PREFIX/hwsim/scripts/"
	cp -a "$B/src/linux/tools/testing/selftests/net/lib.sh" \
		"$B/src/linux/tools/testing/selftests/net/lib" \
		"$B/src/linux/tools/testing/selftests/net/netfilter" "$root$PREFIX/hwsim/selftests/"
	(cd "$root" && find . | cpio -o -H newc -R 0:0 --quiet | gzip -1) > "$OUT/initramfs.gz"
	cp "$OUT/linux/$KIMAGE" "$OUT/kernel"
	ls -l "$OUT/kernel" "$OUT/initramfs.gz"
}

src_all() {
	src_get linux "$LINUX_REPO" "$LINUX_REF"
	src_get pon-tool "$PON_TOOL_REPO" "$PON_TOOL_REF"
	src_get libubox "$LIBUBOX_REPO" "$LIBUBOX_REF"
	src_get libnl-tiny "$LIBNL_TINY_REPO" "$LIBNL_TINY_REF"
	src_get ubus "$UBUS_REPO" "$UBUS_REF"
	src_get uci "$UCI_REPO" "$UCI_REF"
	src_get udebug "$UDEBUG_REPO" "$UDEBUG_REF"
	[ -s "$B/dl/${JSON_C_URL##*/}" ] || curl -sSf -o "$B/dl/${JSON_C_URL##*/}" "$JSON_C_URL"
}

target_build() {
	TARGET=$1
	[ -e "$HERE/targets/$TARGET.conf" ] || die "no target $TARGET"
	. "$HERE/targets/$TARGET.conf"
	OUT=$B/$TARGET
	DL=$B/dl/$TARGET
	PREFIX=/opt/hwsim
	STAGE=$OUT/stage
	echo "== $TARGET"
	do_sdk
	export STAGING_DIR=$OUT/sdk/staging_dir
	PATH=$(echo "$STAGING_DIR"/toolchain-*/bin):$PATH
	export PATH
	for s in rootfs kernel userland initramfs; do
		[ "$step" != all ] && [ "$step" != "$s" ] || "do_$s"
	done
}

mkdir -p "$B/src" "$B/dl"
(
	flock 9
	src_all
) 9> "$B/src/.lock"
for t in $TARGETS; do
	(target_build "$t")
done
echo "== done"
