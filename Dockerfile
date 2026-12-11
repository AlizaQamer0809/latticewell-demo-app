FROM node:20-bullseye
WORKDIR /app
COPY . .
RUN npm run cert
EXPOSE 8443
CMD ["npm", "start"]
