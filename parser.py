def parse_log(file_path):
	events = []

	with open(file_path, "r") as file:
		for line in file:
			parts = line.split()

			event = {
				"date": parts[0],
				"time": parts[1],
				"event": parts[2],
				"status": parts[3],
				"user": parts[4].split("=")[1],
				"ip": parts[5].split("=")[1],
			}

			events.append(event)


	return events