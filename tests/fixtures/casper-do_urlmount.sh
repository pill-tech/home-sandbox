#!/bin/sh
# Excerpt of noble casper 1.494/1.498 scripts/casper (as shipped in the 24.04.5 hwe-initrd): do_urlmount,
# verbatim, for the unit tests of patch_casper and verify-iso. The real file is checked against the pinned ISO's
# hwe-initrd on a disposable build box.
export PATH=/usr/bin:/usr/sbin:/bin:/sbin

mountpoint=/cdrom

do_urlmount() {
    rc=1
    modprobe "${MP_QUIET}" isofs

    [ "$quiet" != "y" ] && log_begin_msg "Trying to download and mount ${URL}"

    target=$(basename "${URL}")

    if wget "${URL}" -O "${target}"; then
        if mount -o ro "${target}" "${mountpoint}"; then
            if is_casper_path $mountpoint && matches_uuid $mountpoint; then
                rc=0
            else
                umount $mountpoint
            fi
        fi
    fi

    return ${rc}
}
