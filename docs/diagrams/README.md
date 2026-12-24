# Diagrams

The pictures in the documentation and the examples. They are drawn by a
script, so that a change is a change to a few lines of text and every
picture keeps the same style.

```bash
python3 -m venv /tmp/diagrams && /tmp/diagrams/bin/pip install fonttools==4.60.1
/tmp/diagrams/bin/python docs/diagrams/draw.py
```

The first run downloads the font, JetBrains Mono, and checks it. The script
writes every `.svg` in this folder and prints nothing. It stops with an
error when a text does not fit its box. Look at the result in a browser
before you commit it.

- [`draw.py`](draw.py): one function for each diagram
- [`wsdiagram.py`](wsdiagram.py): the style: boxes, icons, colours, arrows

## Rules

- Draw diagrams here, not with text characters in a page.
- A picture says only what the page and the code say.
- Draw the borders of a cloud diagram from the outside in: the cloud, the
  region, the VPC and, where it helps, the subnet. Put each resource where
  Huawei Cloud has it:
  - global services (IAM, OBS, Config) inside the cloud, outside the region.
    An OBS bucket still has a region: name it when there is more than one;
  - services of one region (EIP, KMS, KPS, CSMS, SMN, CTS) inside the
    region, outside the VPC;
  - servers, load balancers, databases, security groups and NAT gateways
    inside the VPC.
  [Huawei's list](https://support.huaweicloud.com/intl/en-us/productdesc-iam/iam_01_0024.html)
  says which services are global.
- Give each one a description in `draw.py`, and the same words as the
  alternative text where a page shows it, for people who cannot see it.
- Colours help, but never carry meaning alone.
