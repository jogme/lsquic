FROM ubuntu:latest as build-lsquic

ENV DEBIAN_FRONTEND noninteractive

RUN apt-get update && \
    apt-get install -y apt-utils build-essential git software-properties-common \
                       zlib1g-dev libevent-dev perl cmake

RUN add-apt-repository ppa:longsleep/golang-backports && \
    apt-get update && \
    apt-get install -y golang-1.21-go && \
    cp /usr/lib/go-1.21/bin/go* /usr/bin/.

ENV GOROOT /usr/lib/go-1.21

RUN mkdir /src
WORKDIR /src

RUN mkdir /src/lsquic
COPY ./ /src/lsquic/

RUN git clone --depth=1 https://github.com/google/boringssl.git && \
    cd boringssl && \
    cmake -DBUILD_SHARED_LIBS=1 . && \
    make -j

RUN git clone --single-branch --branch openssl_box3 --depth=1 https://github.com/jogme/openssl.git && \
    cd openssl && \
    ./config no-tests no-apps no-engine && \
    make -j && \
    mv libcrypto.so libcryptobox.so && \
    mv libssl.so libsslbox.so

ENV EXTRA_CFLAGS -DLSQUIC_QIR=1
RUN cd /src/lsquic && \
    git clean -f -d -x && \
    cmake -DLIBSSL_DIR=/src/boringssl -DTEST_OPENSSL_BOX=1 -DOPENSSL_DIR=/src/openssl -DLSQUIC_SHARED_LIB=1 . && \
    make -j

RUN cd lsquic && cp bin/http_client /usr/bin/ && cp bin/http_server /usr/bin

FROM martenseemann/quic-network-simulator-endpoint:latest as lsquic-qir
RUN mkdir /libs
COPY --from=build-lsquic /usr/bin/http_client /usr/bin/http_server /usr/bin/
COPY --from=build-lsquic /src/boringssl/libssl.so /usr/lib/libssl.so
COPY --from=build-lsquic /src/boringssl/libcrypto.so /usr/lib/libcrypto.so
COPY --from=build-lsquic /src/openssl/libcryptobox.so /usr/lib/libcryptobox.so
COPY --from=build-lsquic /src/openssl/libsslbox.so /usr/lib/libsslbox.so
COPY --from=build-lsquic /src/lsquic/src/liblsquic/liblsquic.so /usr/lib/liblsquic.so
COPY --from=build-lsquic /src/lsquic/src/liblsquic/libopenssl_crypto.so /usr/lib/libopenssl_crypto.so
RUN apt-get update && \
    apt-get install -y libevent-dev
COPY qir/run_endpoint.sh .
RUN chmod +x run_endpoint.sh
ENTRYPOINT [ "./run_endpoint.sh" ]
