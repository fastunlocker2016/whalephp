PHP_ARG_ENABLE([wallphp_loader],
  [whether to enable WALLPHP native loader support],
  [AS_HELP_STRING([--enable-wallphp-loader], [Enable WALLPHP native loader extension])],
  [no])

if test "$PHP_WALLPHP_LOADER" != "no"; then
  AC_DEFINE(HAVE_WALLPHP_LOADER, 1, [Have WALLPHP native loader])
  PHP_ADD_INCLUDE([../wallphp-crypto-rs/include])
  PHP_ADD_LIBRARY_WITH_PATH(wallphp_crypto, [../wallphp-crypto-rs/target/release], WALLPHP_LOADER_SHARED_LIBADD)
  PHP_ADD_LIBRARY(crypto, 1, WALLPHP_LOADER_SHARED_LIBADD)
  PHP_ADD_LIBRARY(dl, 1, WALLPHP_LOADER_SHARED_LIBADD)
  PHP_ADD_LIBRARY(pthread, 1, WALLPHP_LOADER_SHARED_LIBADD)
  PHP_ADD_LIBRARY(m, 1, WALLPHP_LOADER_SHARED_LIBADD)
  PHP_SUBST(WALLPHP_LOADER_SHARED_LIBADD)
  PHP_NEW_EXTENSION(wallphp_loader, wallphp_loader.c wallphp_bytecode.c, $ext_shared)
fi
