run:
	docker compose down
	docker compose up -d --build sshportal testserver
	docker compose build client
	docker compose exec -T sshportal /bin/sshportal healthcheck --wait --quiet
	docker compose run client /integration/_client.sh || (docker compose logs sshportal; docker compose down; exit 1)
	docker compose down

build:
	docker compose build
