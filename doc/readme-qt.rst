Bitbar-qt: Qt5 GUI for Bitbar
=============================

Build instructions
==================

Debian / Ubuntu (22.04 LTS+)
----------------------------

First, make sure that the required packages for Qt5 development are installed:

::

    sudo apt-get update
    sudo apt-get install build-essential qtbase5-dev qttools5-dev-tools \
        qt5-image-formats-plugins libwebp-dev libboost-all-dev \
        libssl-dev libdb-dev libdb++-dev libminiupnpc-dev libqrencode-dev

Then generate the Makefile and compile:

::

    qmake
    make -j$(nproc)

Alternatively, install Qt Creator and open the ``bitbar-qt.pro`` file.

An executable named ``bitbar-qt`` will be built.




Berkeley DB version warning
===========================

**Berkeley DB databases are not forward-compatible across major versions.**

Ubuntu 22.04+ provides Berkeley DB 5.3 via ``libdb-dev`` and ``libdb++-dev``.
The first time you run a binary compiled against BDB 5.3 on an older ``wallet.dat``
(such as one created with BDB 4.8 or 5.1), the database will be upgraded in place.
Older binaries linked against BDB 4.8 will no longer be able to open the upgraded
wallet file. Always back up ``wallet.dat`` before upgrading.
