..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Sign upatches with an HSM
=========================

Use an ML-DSA-87 HSM key and its DER X.509 certificate with a subject key
identifier. Set ``SHIRUDO_SIGN_OPENSSL_CONF`` to a trusted configuration
that activates the signing provider and the OpenSSL default provider.

Follow the `OpenSSL PKCS #11 provider setup guide
<https://github.com/openssl-projects/pkcs11-provider/blob/main/HOWTO.md>`_.
Pass a PKCS #11 URI that selects one private key to ``--key`` and its
certificate to ``--cert``.

.. code-block:: console

   operator$ SHIRUDO_SIGN_OPENSSL_CONF="$PWD/pkcs11.cnf" \
       shirudo build example.bpf.c \
       --key 'pkcs11:token=signing;object=upatch-key;type=private' \
       --cert signer.der -o example.upatch

See :doc:`keys` to vouch for and enroll the signing certificate.
