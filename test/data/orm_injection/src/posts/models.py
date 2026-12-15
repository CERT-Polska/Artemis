from django.db import models


class Author(models.Model):
    name = models.CharField(max_length=100)  # type: ignore[var-annotated, unused-ignore]
    email = models.EmailField()  # type: ignore[var-annotated, unused-ignore]


class Category(models.Model):
    name = models.CharField(max_length=100)  # type: ignore[var-annotated, unused-ignore]


class Post(models.Model):
    title = models.CharField(max_length=200)  # type: ignore[var-annotated, unused-ignore]
    content = models.TextField()  # type: ignore[var-annotated, unused-ignore]
    creation_date = models.DateTimeField()  # type: ignore[var-annotated, unused-ignore]
    author = models.ForeignKey(Author, on_delete=models.CASCADE)  # type: ignore[var-annotated, unused-ignore]
    category = models.ForeignKey(Category, on_delete=models.CASCADE)  # type: ignore[var-annotated, unused-ignore]
