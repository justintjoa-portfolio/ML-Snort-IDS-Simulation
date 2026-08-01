docker compose down

sudo chown -R "$(id -u):$(id -g)" results

timestamp=$(date +%Y%m%d_%H%M%S)
destination="cached_results/$timestamp"

mkdir -p "$destination"
cp -a results/. "$destination/"