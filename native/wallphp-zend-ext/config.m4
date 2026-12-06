PHP_ARG_ENABLE([whalephp],
  [whether to enable WhalePHP native Zend loader support],
  [AS_HELP_STRING([--enable-whalephp], [Enable WhalePHP native Zend loader extension])],
  [no])

if test "$PHP_WHALEPHP" != "no"; then
  AC_DEFINE([HAVE_WHALEPHP], [1], [Have WhalePHP native loader])
  PHP_ADD_INCLUDE([../wallphp-crypto-rs/include])
  PHP_ADD_LIBRARY_WITH_PATH([wallphp_crypto], [../wallphp-crypto-rs/target/release], [WHALEPHP_SHARED_LIBADD])
  PHP_ADD_LIBRARY([crypto], [1], [WHALEPHP_SHARED_LIBADD])
  PHP_ADD_LIBRARY([dl], [1], [WHALEPHP_SHARED_LIBADD])
  PHP_ADD_LIBRARY([pthread], [1], [WHALEPHP_SHARED_LIBADD])
  PHP_ADD_LIBRARY([m], [1], [WHALEPHP_SHARED_LIBADD])
  WHALEPHP_SHARED_LIBADD="$WHALEPHP_SHARED_LIBADD -Wl,--version-script=whalephp.map -Wl,--exclude-libs,ALL -Wl,-z,relro,-z,now"
  PHP_SUBST([WHALEPHP_SHARED_LIBADD])
  PHP_NEW_EXTENSION([whalephp], [wallphp_loader.c wallphp_bytecode.c], [$ext_shared],, [-DCOMPILE_DL_WHALEPHP=1 -DWHALEPHP_RUNTIME_ONLY=1 -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2])
fi
