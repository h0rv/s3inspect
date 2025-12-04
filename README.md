# s3inspect

Inspect S3 presigned URLs.

```bash
uvx --from git+https://github.com/h0rv/s3inspect s3inspect "https://bucket.s3.amazonaws.com/key?..."
```

Shows bucket/key, region, expiry, signature details. Supports SigV4 and SigV2.
