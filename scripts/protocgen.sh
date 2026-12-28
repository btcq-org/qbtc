#!/usr/bin/env bash

set -e


echo "Generating gogo proto code"
cd proto

buf generate --template buf.gen.gogo.yaml

cp  github.com/qbtc-net/qbtc/common/*.pb.go ../common/
cp -r github.com/qbtc-net/qbtc/x/* ../x
rm -rf github.com
