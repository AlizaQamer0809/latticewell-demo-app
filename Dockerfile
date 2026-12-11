FROM node:24-slim
WORKDIR /app
COPY . .
RUN npm run cert
EXPOSE 8443
CMD ["npm", "start"]
