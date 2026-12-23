.DEFAULT_GOAL := publish

images:
	go run ./tools/check-image-pins -bake-local

publish:
	docker push ghcr.io/pklnx/nuntius-root:dev
