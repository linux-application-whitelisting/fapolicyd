AC_REVISION($Revision: 1.3 $)dnl
AC_INIT([fapolicyd],[2.0.4])
AC_PREREQ([2.60])dnl
AC_CONFIG_HEADERS([config.h])
AC_CONFIG_MACRO_DIR([m4])

AC_USE_SYSTEM_EXTENSIONS
AC_SYS_LARGEFILE

AC_CANONICAL_TARGET
AM_INIT_AUTOMAKE(foreign subdir-objects)
LT_INIT
AC_SUBST(LIBTOOL_DEPS)

AC_MSG_CHECKING([whether build host is RHEL 8])
fapolicyd_rhel8=no
if test -r /etc/os-release; then
	fapolicyd_rhel8=`(
		. /etc/os-release
		if test "x$ID" = xrhel; then
			case "$VERSION_ID" in
			8|8.*)
				echo yes
				;;
			*)
				echo no
				;;
			esac
		else
			echo no
		fi
	)`
fi
AC_MSG_RESULT([$fapolicyd_rhel8])
if test "x$fapolicyd_rhel8" = xyes; then
	AC_DEFINE([FAPOLICYD_RHEL8], [1],
		[Define if the build host is Red Hat Enterprise Linux 8])
fi

echo .
echo Checking for programs
AC_PROG_CC
AM_PROG_CC_C_O
AC_PROG_INSTALL
AC_PROG_AWK
PKG_PROG_PKG_CONFIG
AC_CHECK_PROG([FILE_COMM], "file", "yes", "no")
if test "$FILE_COMM" = "no"; then
	AC_MSG_ERROR([Unable to find the file program need to build magic databases])
fi
AC_PATH_PROG([PYTHON3], [python3], [])
withval=""
AC_ARG_WITH(python3-path,
AS_HELP_STRING([--with-python3-path=PATH],[path used to replace %python3_path% in sample rules]),
python3_path=$withval,python3_path=auto)
case x$python3_path in
	xyes|xno)
		AC_MSG_ERROR([--with-python3-path requires a full path])
		;;
esac
if test x$python3_path = xauto; then
	if test -n "$PYTHON3"; then
		python3_path=`readlink -f "$PYTHON3" 2>/dev/null || echo "$PYTHON3"`
	else
		python3_path=/usr/bin/python3
	fi
fi
AC_SUBST([python3_path], [$python3_path])
AC_CHECK_MEMBER([struct fanotify_response_info_audit_rule.rule_number],
	[perm=yes], [perm=no], [[#include <sys/fanotify.h>]])
if test $perm = "yes"; then
	AC_DEFINE(FAN_AUDIT_RULE_NUM, 1,[Define if kernel supports audit rule numbers])
fi

echo .
echo Checking compiler options

AC_C_CONST
AC_C_INLINE

withval=""
AC_ARG_WITH(debug,
AS_HELP_STRING([--with-debug],[turn on debugging (default=no)]),
AC_DEFINE(DEBUG,1,[Define if you want to enable runtime debug checking.]),
[])

AC_MSG_CHECKING(__attr_access support)
AC_COMPILE_IFELSE(
  [AC_LANG_SOURCE(
    [[
      #include <stdio.h>
      int audit_fgets(char *buf, size_t blen, int fd)
        __attr_access ((__write_only__, 1, 2));
      int main(void) { return 0; }]])],
  [ACCESS="yes"],
  [ACCESS="no"]
)
AC_MSG_RESULT($ACCESS)

AC_MSG_CHECKING(__attr_dealloc_free support)
AC_COMPILE_IFELSE(
  [AC_LANG_SOURCE(
    [[
      #include <stdlib.h>
      const char *strdup(const char *buf) __attr_dealloc_free;
      int main(void) { return 0; }]])],
  [DEALLOC="yes"],
  [DEALLOC="no"]
)
AC_MSG_RESULT($DEALLOC)


withval=""
AC_ARG_WITH(asan,
AS_HELP_STRING([--with-asan],[build with asan sanitizer (default=no)]),
use_asan=yes,use_asan=$withval)

if test x$use_asan = xyes ; then
  AC_LANG_PUSH([C])

  CCFLAGS="-fno-omit-frame-pointer"
  ASAN_CFLAGS=""

  for CFLAG in $CCFLAGS; do
      echo -n "checking for $CFLAG... "
      TMPFLAGS="$CFLAGS"
      CFLAGS="$CFLAGS $CFLAG"
      AC_LINK_IFELSE([AC_LANG_PROGRAM([[]], [[]])],[ASAN_CFLAGS="$ASAN_CFLAGS $CFLAG"
      AC_MSG_RESULT(yes)],
      [AC_MSG_RESULT(no)])
      CFLAGS="$TMPFLAGS"
  done

  LLDFLAGS="-faddress-sanitizer -fsanitize=address"
  ASAN_LDFLAGS=""

  for LDFLAG in $LLDFLAGS; do
      echo -n "checking for $LDFLAG... "
      TMPLDFLAGS="$LDFLAGS"
      LDFLAGS="$LDFLAGS $LDFLAG"
      AC_LINK_IFELSE([AC_LANG_PROGRAM([[]], [[]])],[ASAN_LDFLAGS="$ASAN_LDFLAGS $LDFLAG"
      AC_MSG_RESULT(yes)],
      [AC_MSG_RESULT(no)])
      LDFLAGS="$TMPLDFLAGS"
  done

 # how many flags should pass? just one "-fno-omit-frame-pointer"
  if [[ -z "$ASAN_CFLAGS" ]] || [[ "`echo "$ASAN_CFLAGS" | wc -w`" -ne 1 ]]; then
     AC_MSG_ERROR([ Compiler does not support asan sanitizer cflags ])
  fi

  # how many flags should pass? just one of "-faddress-sanitizer -fsanitize=address"
  if [[ -z "$ASAN_LDFLAGS" ]] || [[ "`echo "$ASAN_LDFLAGS" | wc -w`" -ne 1 ]]; then
     AC_MSG_ERROR([ Compiler does not support asan sanitizer ldflags])
  fi

  CFLAGS="$CFLAGS $ASAN_CFLAGS -O0"
  LDFLAGS="$LDFLAGS $ASAN_LDFLAGS"
  AC_DEFINE([USE_ASAN], [1], [Address Sanitizer is enabled])
fi

AC_ARG_WITH(audit,
AS_HELP_STRING([--with-audit],[turn on decision auditing (default=no)]),
AC_DEFINE(USE_AUDIT,1,[Define if you want to enable decision auditing.]),
[])
AC_CHECK_DECLS([FAN_AUDIT], [], [], [[#include <linux/fanotify.h>]])
AC_CHECK_DECLS([FAN_OPEN_EXEC_PERM], [perm=yes], [perm=no], [[#include <linux/fanotify.h>]])
if test $perm = "no"; then
	AC_MSG_ERROR([FAN_OPEN_EXEC_PERM is not defined in linux/fanotify.h. It is required for the kernel to support it])
fi
AC_CHECK_DECLS([FAN_MARK_FILESYSTEM], [], [], [[#include <linux/fanotify.h>]])

dnl Check target interfaces without running privileged code on the build host.
dnl Startup probes the running kernel as vendor backports and deployment vary.
AC_CACHE_CHECK([for mount attachment notification interfaces],
	[fapolicyd_cv_mount_events],
	[AC_LINK_IFELSE(
		[AC_LANG_PROGRAM([[
#include <fcntl.h>
#include <linux/mount.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
		]], [[
			struct fanotify_event_info_mnt event = {
				.hdr.info_type = FAN_EVENT_INFO_TYPE_MNT,
				.mnt_id = 0,
			};
			struct mnt_id_req req = {
				.size = MNT_ID_REQ_SIZE_VER0,
				.mnt_id = event.mnt_id,
				.param = STATMOUNT_MNT_POINT | STATMOUNT_FS_TYPE,
			};
			struct statmount info;
			struct statx st;
			int fd = fanotify_init(FAN_REPORT_MNT, O_RDONLY);

			return statx(AT_FDCWD, "/", AT_NO_AUTOMOUNT,
				     STATX_MNT_ID_UNIQUE, &st) ||
				syscall(SYS_statmount, &req, &info,
					sizeof(info), 0) ||
				fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_MNTNS,
					      FAN_MNT_ATTACH, AT_FDCWD,
					      "/proc/self/ns/mnt");
		]])],
		[fapolicyd_cv_mount_events=yes],
		[fapolicyd_cv_mount_events=no])])
if test x$fapolicyd_cv_mount_events = xyes; then
	AC_DEFINE([HAVE_MOUNT_EVENTS], [1],
		[Define if mount attachment notification interfaces are available])
fi

enable_fanotify_fs_error=no
dnl FAN_FS_ERROR shutdown currently exposes a kernel close(2) hang. Keep the
dnl monitor compiled out until the kernel problem is understood.
dnl AC_ARG_ENABLE(fanotify-fs-error,
dnl AS_HELP_STRING([--disable-fanotify-fs-error],
dnl [disable FAN_FS_ERROR health monitoring even when supported]),
dnl [enable_fanotify_fs_error=$enableval],
dnl [enable_fanotify_fs_error=yes])
dnl case x$enable_fanotify_fs_error in
dnl 	xyes)
dnl 		AC_DEFINE([FAPOLICYD_ENABLE_FANOTIFY_FS_ERROR], [1],
dnl 			[Define to enable FAN_FS_ERROR health monitoring])
dnl 		;;
dnl 	xno)
dnl 		;;
dnl 	*)
dnl 		AC_MSG_ERROR([bad value $enableval for --enable-fanotify-fs-error])
dnl 		;;
dnl esac

withval=""
AC_ARG_WITH(rpm,
AS_HELP_STRING([--with-rpm],[Use the rpm database as a trust source]),
use_rpm=$withval,use_rpm=yes)

if test x$use_rpm = xyes ; then
    AC_CHECK_LIB(rpm, rpmtsInitIterator, , [AC_MSG_ERROR([librpm not found])], -lrpm)
    AC_CHECK_LIB(rpmio, rpmFreeCrypto, , [AC_MSG_ERROR([librpmio not found])], -lrpmio)
    AC_DEFINE(USE_RPM,1,[Define if you want to use the rpm database as trust source.])
fi
AM_CONDITIONAL(WITH_RPM, test x$use_rpm = xyes)

withval=""
AC_ARG_WITH(rpm-plugin,
AS_HELP_STRING([--with-rpm-plugin],
[Build the RPM transaction plugin (default=auto with the public plugin API)]),
use_rpm_plugin=$withval,use_rpm_plugin=auto)

case x$use_rpm_plugin in
	xyes|xno|xauto)
		;;
	*)
		AC_MSG_ERROR([bad value $use_rpm_plugin for --with-rpm-plugin])
		;;
esac

if test x$use_rpm != xyes && test x$use_rpm_plugin = xauto; then
	use_rpm_plugin=no
fi

if test x$use_rpm_plugin != xno; then
	rpm_plugin_requested=$use_rpm_plugin
	rpm_plugin_api=no
	PKG_CHECK_MODULES([RPM_PLUGIN], [rpm],
	[
		saved_CPPFLAGS=$CPPFLAGS
		CPPFLAGS="$CPPFLAGS $RPM_PLUGIN_CFLAGS"
		AC_MSG_CHECKING([for the public RPM plugin API])
		AC_COMPILE_IFELSE(
			[AC_LANG_PROGRAM(
				[[#include <rpm/rpmplugin.h>]],
				[[struct rpmPluginHooks_s hooks = { 0 };
				  rpmFsmOp op = FAF_UNOWNED;
				  hooks.fsm_file_prepare = 0;
				  return op == 0;]])],
			[rpm_plugin_api=yes], [rpm_plugin_api=no])
		AC_MSG_RESULT([$rpm_plugin_api])
		CPPFLAGS=$saved_CPPFLAGS
	],
	[:])

	if test x$rpm_plugin_api = xyes; then
		use_rpm_plugin=yes
		PKG_CHECK_VAR([RPM_PLUGIN_DIR], [rpm], [rpmplugindir], [],
			[PKG_CHECK_VAR([RPM_LIBDIR], [rpm], [libdir])
			 RPM_PLUGIN_DIR="$RPM_LIBDIR/rpm-plugins"])
		PKG_CHECK_VAR([RPM_HOME], [rpm], [rpmhome])
		RPM_MACRO_DIR="$RPM_HOME/macros.d"
	else
		if test x$rpm_plugin_requested = xyes; then
			AC_MSG_ERROR([the public RPM plugin API is required])
		fi
		use_rpm_plugin=no
	fi
fi
AC_SUBST([RPM_PLUGIN_DIR])
AC_SUBST([RPM_MACRO_DIR])
AM_CONDITIONAL(WITH_RPM_PLUGIN, test x$use_rpm_plugin = xyes)
if test x$use_rpm_plugin = xyes; then
	AC_DEFINE([HAVE_RPM_PLUGIN], [1],
		[Define when building the fapolicyd-owned RPM plugin])
fi

withval=""
AC_ARG_WITH(deb,
AS_HELP_STRING([--with-deb],[Use the deb database as a trust source]),
use_deb=$withval,use_deb=no)

if test x$use_deb = xyes ; then
    AC_CHECK_LIB(dpkg, pkg_array_init_from_hash, , [AC_MSG_ERROR([libdpkg not found])], -ldpkg)
    AC_DEFINE(USE_DEB,1,[Define if you want to use the deb database as trust source.])
    AC_CHECK_LIB(md, MD5Final, , [AC_MSG_ERROR([libmd is missing])], -lmd)
    AC_CHECK_MEMBERS([struct conffile.flags], [], [], [[
#define LIBDPKG_VOLATILE_API 1
#include <dpkg/dpkg-db.h>
    ]])
fi
AM_CONDITIONAL(WITH_DEB, test x$use_deb = xyes)

AM_CONDITIONAL(NEED_MD5, test x$use_deb = xyes)

withval=""
AC_ARG_WITH(perf-test,
AS_HELP_STRING([--with-perf-test],[Build and install a performance test utility]),
use_perf_test=$withval,use_perf_test=no)
AM_CONDITIONAL(WITH_PERF_TEST, test x$use_perf_test = xyes)

AC_ARG_ENABLE(stress,
AS_HELP_STRING([--enable-stress],
[Build non-installed stress test helper (default=no)]),
use_stress=$enableval,use_stress=no)
AM_CONDITIONAL(WITH_STRESS, test x$use_stress = xyes)

AC_ARG_ENABLE(systemd-watchdog,
AS_HELP_STRING([--disable-systemd-watchdog],
[disable systemd Type=notify and watchdog support]),
enable_systemd_watchdog=$enableval,enable_systemd_watchdog=yes)
case x$enable_systemd_watchdog in
	xyes)
		AC_DEFINE([FAPOLICYD_ENABLE_SYSTEMD_WATCHDOG], [1],
			[Define to enable systemd notify/watchdog integration])
		FAPOLICYD_SERVICE_TYPE=notify
		FAPOLICYD_SERVICE_NOTIFY_ACCESS=NotifyAccess=main
		FAPOLICYD_SERVICE_PIDFILE=
		FAPOLICYD_SERVICE_EXEC='/usr/sbin/fapolicyd --foreground'
		FAPOLICYD_SERVICE_WATCHDOG=WatchdogSec=10s
		;;
	xno)
		FAPOLICYD_SERVICE_TYPE=forking
		FAPOLICYD_SERVICE_NOTIFY_ACCESS=
		FAPOLICYD_SERVICE_PIDFILE=PIDFile=/run/fapolicyd/fapolicyd.pid
		FAPOLICYD_SERVICE_EXEC=/usr/sbin/fapolicyd
		FAPOLICYD_SERVICE_WATCHDOG=
		;;
	*)
		AC_MSG_ERROR([bad value $enableval for --enable-systemd-watchdog])
		;;
esac
AC_SUBST([FAPOLICYD_SERVICE_TYPE])
AC_SUBST([FAPOLICYD_SERVICE_NOTIFY_ACCESS])
AC_SUBST([FAPOLICYD_SERVICE_PIDFILE])
AC_SUBST([FAPOLICYD_SERVICE_EXEC])
AC_SUBST([FAPOLICYD_SERVICE_WATCHDOG])

dnl FIXME some day pass this on the command line
def_systemdsystemunitdir=${prefix}/lib/systemd/system
def_tmpfilesdir=/usr/lib/tmpfiles.d
def_sysusersdir=/usr/lib/sysusers.d

PKG_CHECK_VAR([systemdsystemunitdir], [systemd], [systemdsystemunitdir], [],
	[systemdsystemunitdir=$def_systemdsystemunitdir])
PKG_CHECK_VAR([tmpfilesdir], [systemd], [tmpfilesdir], [],
	[tmpfilesdir=$def_tmpfilesdir])
PKG_CHECK_VAR([sysusersdir], [systemd], [sysusersdir], [],
	[sysusersdir=$def_sysusersdir])

AC_SUBST([systemdsystemunitdir], [$systemdsystemunitdir])
AC_SUBST([tmpfilesdir], [$tmpfilesdir])
AC_SUBST([sysusersdir], [$sysusersdir])

echo .
echo Checking for required header files
AC_CHECK_HEADER(sys/fanotify.h, , [AC_MSG_ERROR(
["Couldn't find sys/fanotify.h...your kernel might not be new enough"] )])
AC_CHECK_FUNCS(fexecve, [], [])
AC_CHECK_FUNCS([mallinfo2])

AC_CHECK_HEADER(uthash.h, , [AC_MSG_ERROR(
["Couldn't find uthash.h...uthash-devel is missing"] )])


echo .
echo Checking for required libraries
AC_CHECK_LIB(udev, udev_device_get_devnode, , [AC_MSG_ERROR([libudev not found])], -ludev)
AC_CHECK_LIB(crypto, SHA256, , [AC_MSG_ERROR([openssl libcrypto not found])], -lcrypto)
AC_CHECK_LIB(magic, magic_descriptor, , [AC_MSG_ERROR([libmagic not found])], -lmagic)
AC_CHECK_LIB(cap-ng, capng_change_id, , [AC_MSG_ERROR([libcap-ng not found])], -lcap-ng)
AC_CHECK_LIB(seccomp, seccomp_rule_add, , [AC_MSG_ERROR([libseccomp not found])], -lseccomp)
AC_CHECK_LIB(lmdb, mdb_env_create, , [AC_MSG_ERROR([liblmdb not found])], -llmdb)

LD_SO_PATH

AC_CONFIG_FILES([Makefile
	src/Makefile
	src/tests/Makefile
	src/tests/stress/Makefile
	init/Makefile
	init/fapolicyd.service
	doc/Makefile
	rules.d/Makefile])
AC_OUTPUT

echo .
echo "

  fapolicyd Version:      $VERSION
  Target:                 $target
  Installation prefix:    $prefix
  Compiler:               $CC
  Compiler flags:
`echo $CFLAGS | fmt -w 50 | sed 's,^,                          ,'`
  Linker flags:
`echo $LDFLAGS | fmt -w 50 | sed 's,^,                          ,'`
  __attr_access support:  $ACCESS
  __attr_dealloc_free support: $DEALLOC
  Mount attachment notifications: $fapolicyd_cv_mount_events
  FAN_FS_ERROR monitoring: $enable_fanotify_fs_error
  systemd watchdog:      $enable_systemd_watchdog
  RPM transaction plugin: $use_rpm_plugin
"
 
