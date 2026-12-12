Name: asset-demo
#!RemoteAssetUrl: https://example.org/inventory.tar.gz sha256:0123456789
#!RemoteAssetUrl: localdir
#!RemoteAsset
Source0: git+https://example.org/upstream.git?ref=main#/asset-content
#!CreateArchive: build-tree
Source: packed-source.tar.zst
Source9: extra-source.tar.gz
Source: following-source.tar.gz
Patch: legacy.patch
Patch0: replacement.patch
Patch: following.patch
