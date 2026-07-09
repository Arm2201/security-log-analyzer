def parse_log(file_path):
	events = []

	with open(file_path, "r") as file:
		for line in file:
			print(line)

	return events
