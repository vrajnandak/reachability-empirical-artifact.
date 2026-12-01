import yaml
d = {"k": yaml.load}
d2 = d
d2["k"]("payload")
