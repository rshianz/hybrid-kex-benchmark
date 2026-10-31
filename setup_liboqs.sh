set -euo pipefail
pip install -r requirements.txt --break-system-packages
git clone --depth 1 --branch 0.14.0 https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir -p build && cd build
cmake -GNinja .. -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024" \
  -DOQS_USE_OPENSSL=OFF -DCMAKE_INSTALL_PREFIX="$HOME/oqs-install"
ninja install
echo "Now run:  export OQS_INSTALL_PATH=$HOME/oqs-install"
