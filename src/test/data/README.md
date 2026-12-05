Description
------------

This directory contains data-driven tests for various aspects of Bitcoin.

License
--------

The data files in this directory are distributed under the MIT software
license, see the accompanying file COPYING or
https://www.opensource.org/licenses/mit-license.php.


The files `bip360_p2mr_construction.json` and `bip360_p2mr_spending.json` are the
test vectors of BIP 360, copied unmodified from the `bip-0360/ref-impl/common/tests/data`
directory of https://github.com/bitcoin/bips (commit c597d68), and are distributed
under the BSD-3-Clause license of that BIP.

`shrincs_vectors.json` and `pq_script_vectors.json` were generated with the Python
reference implementation of the draft SHRINCS BIP
(https://github.com/SHRINCS/shrincs-bip, commit f6f5c547), which is vendored in
`test/functional/test_framework/shrincs.py`. The generators are
`contrib/devtools/gen_shrincs_vectors.py` and `contrib/devtools/gen_pq_script_vectors.py`.
