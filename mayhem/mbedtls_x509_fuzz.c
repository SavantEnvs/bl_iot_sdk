/*
 * mbedtls_lts (components/security/mbedtls_lts/mbedtls, 2.28.2) DER/PEM parsers: X.509 certificates,
 * CRLs, CSRs and private/public keys. Byte 0 selects the parser, the rest is the file content.
 */
#include <stddef.h>
#include <stdint.h>
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_crl.h"
#include "mbedtls/x509_csr.h"
#include "mbedtls/pk.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  uint8_t sel = data[0] % 5;
  data++; size--;
  char buf[512];
  switch (sel) {
  case 0: {
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse(&crt, data, size) == 0) {
      mbedtls_x509_crt_info(buf, sizeof(buf), "", &crt);
      mbedtls_x509_dn_gets(buf, sizeof(buf), &crt.subject);
    }
    mbedtls_x509_crt_free(&crt);
    break;
  }
  case 1: {
    mbedtls_x509_crl crl;
    mbedtls_x509_crl_init(&crl);
    if (mbedtls_x509_crl_parse(&crl, data, size) == 0) mbedtls_x509_crl_info(buf, sizeof(buf), "", &crl);
    mbedtls_x509_crl_free(&crl);
    break;
  }
  case 2: {
    mbedtls_x509_csr csr;
    mbedtls_x509_csr_init(&csr);
    if (mbedtls_x509_csr_parse(&csr, data, size) == 0) mbedtls_x509_csr_info(buf, sizeof(buf), "", &csr);
    mbedtls_x509_csr_free(&csr);
    break;
  }
  case 3: {
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    mbedtls_pk_parse_key(&pk, data, size, NULL, 0);
    mbedtls_pk_free(&pk);
    break;
  }
  default: {
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    mbedtls_pk_parse_public_key(&pk, data, size);
    mbedtls_pk_free(&pk);
    break;
  }
  }
  return 0;
}
